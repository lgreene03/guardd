#!/bin/sh
# The checks of the Linux daemon. Runs as
# root inside the Ubuntu VM linux-spike, never on a physical machine, with
# guardd-linux built at $SRC/target/release. The checks act as gtest, a
# disposable account this script makes and deletes, holding decoys only.
#
#   install [MARKS] [EXTRA...]
#               install guardd-linux and its systemd unit, with a drop-in
#               adding the stand-in agent root /opt/guard-test/agent-sh (a
#               copy of /bin/dash), and start it; MARKS is filesystem
#               (the default) or inodes
#   setup       make gtest, its decoys and the stand-in agent
#   boundary    the stand-in agent, its children and a stand-in install
#               script are refused the decoys under their rules, and a
#               script's start of the agent under R-012; the developer
#               reads every decoy and starts the agent
#   late        install with every session open of ~/.aws held 5 s: the
#               agent's read is refused by the watchdog within its deadline,
#               while the developer's work goes on; the same daemon runs on
#   restart     kill -9 the daemon while a session reads a decoy over and
#               over: how long until systemd has it refusing again, and
#               how many reads the gap let through
#   latency     time a clean `cargo build` of a small crate with Guard off,
#               with each kind of marks, and inside a session
#   closed      after setup: install with a stand-in runner's temporary
#               folder and its command files' folder closed (--closed,
#               R-026). Every open there is refused to the stand-in agent and
#               a stand-in install script, by path, through a symbolic link,
#               as a write and as an exec (a script's and a program's), by a
#               name that is not UTF-8, and one too long for the kernel to
#               give; the job's own step and guard-session's forwarder keep
#               their access, also while the worker is held; a folder beside
#               it stays open; a hard link made outside, and a session's own
#               command guardd-linux does not know as a session, are let
#               through, known limits of the check. Then guard-session
#               --closed: the folder hidden from the session, a file the
#               command names by its path too, but for the step's script
#               named with --readable, which runs and cannot be changed;
#               renaming the folder refused; renaming a folder above it, or
#               a hard link out, reaching nothing; a working folder inside
#               it refused; the forwarder still writing the real file. With
#               --readable, a stand-in artifacts list below the folder read
#               at its place, read-only, and refused to an install script;
#               nothing kept for a link at its path, one along it, one made
#               outside, or a file not there, which still runs the command.
#               Then the control socket: guard-session has guardd-linux open
#               each session, so the session's own commands are refused the
#               folder and the decoys, but for a file named with --readable,
#               and told by rule and count; no session process, and no root
#               process inside a session, can open, read or end a session;
#               and with guardd-linux stopped guard-session runs nothing
#               without --allow-missing. Each refusal is told on the step's
#               own log as a workflow command, and --on-block fail fails a
#               step that succeeded but was refused. Then the account
#               socket: gtest, with no sudo, has guardd-linux make each
#               step's session, the folder hidden but for the step's script,
#               a read there refused and told, the forwarder writing as
#               gtest; and gtest inside the stand-in agent's session is
#               refused one.
#               guard-session is $SRC/target/release/guard-session unless
#               GUARD_SESSION names it; a copy of root's in /opt/guard-test
#               is run as gtest. The daemon runs on without --closed after
#   bind        after setup: Ubuntu's git, recorded as the installer would
#               (bind-consumers.sh: root's alone down its path, its MD5
#               dpkg's record, then its SHA-256), and guardd-linux started
#               with it as git's consumer, Yama's ptrace_scope at 2, core
#               dumps written to a file and each session's hard core limit
#               0. The bound git hands a stand-in git credential to the
#               stand-in agent's session, its digest made once at the start
#               and kept; a copy of git in gtest's home, a byte-identical
#               copy root put elsewhere, Ubuntu's own /usr/lib/git-core/git,
#               the session's cat, the bound git reading another credential,
#               the real git under root's strace, in a user namespace the
#               session made, with a hard core limit the session could
#               raise, and with dumps piped to apport are refused it; and
#               python3, bound to the AWS files as a stand-in for a tool
#               with threads, is refused them with its second thread
#               traced, and its own writes to them in place, five ways and
#               by a hard link in the AWS CLI's cache, while its write to a
#               token there, its write in no session, and 4,000 reads from
#               eight threads, and sixteen of the tool at once, on a busy
#               machine go through. The developer's own opens are timed
#               beside a session whose openers have no processor, and
#               another session's bound tool reads. Then git changed in
#               place, and another file renamed over it, each refused, and
#               each put back bound again; the daemon's start-up check names
#               a changed git; with ptrace_scope at 1 nothing binds. Ubuntu's
#               git is put back as its package shipped it, dpkg --verify
#               shows. Then bind-consumers.sh binds no ssh, and the real
#               ssh, named a consumer by hand all the same, is refused the
#               stand-in key. Then Guard's own git helper, built at
#               $SRC/target/release, set-group-ID to a group the check
#               makes and no account holds, at ptrace_scope 1 with dumps
#               piped as found and fs.suid_dumpable 0: it hands the session
#               the stand-in, alone and through git credential fill, while
#               git itself, a plain copy of the helper, the helper under
#               no_new_privs, on a nosuid mount, under the session's strace
#               or root's, with GLIBC_TUNABLES set, in a user namespace and
#               with fs.suid_dumpable 2, and a set-group-ID copy the daemon
#               was not given as the helper, are refused; a helper started
#               at fs.suid_dumpable 2 and ended by SIGABRT leaves no core
#               dump; its store, its read refused, writes nothing, and
#               bound it leaves the store in gtest's group, at its inode,
#               with no lock file; a session's hard link of the store is
#               refused by its inode; the helper refuses a store with a
#               second name; and ~/.aws/credentials renamed to the store's
#               name is refused under R-001. The
#               developer's own strace on git works. The scope, the dump
#               settings and the group are set back, and the daemon runs on
#               with no consumer after
#   selfprotect after setup, with pkexec installed: guardd-linux with
#               filesystem marks. No session may run a program that can
#               raise its privilege (R-027): the stand-in agent's sudo -n
#               true as admin, an install script's, su, pkexec,
#               unix_chkpwd, systemd-run, fusermount3, set-user-ID and
#               set-group-ID copies root made of id, a copy root gave
#               cap_setuid, and a set-user-ID copy on a tmpfs mounted since
#               the start, and on one mounted there again, are refused,
#               each told in the log; the developer's own sudo -n true
#               where the VM permits it, their own runs of those copies,
#               fusermount3, a set-user-ID program of another account's,
#               ping, snap-confine by its file, and a session with
#               no_new_privs, as a CI step's, whose sudo fails by itself,
#               are not; in observe mode the session's sudo is told, not
#               refused. Then polkit, with the installer's rule: the
#               agent's systemctl stop of a stand-in unit, and its ask over
#               D-Bus with busctl, are refused, the developer's own let
#               through; gtest gets no answer from the polkit socket; while
#               a session's open holds the worker past the socket's 2 s, the
#               developer's own stop is refused too; and with guardd-linux
#               stopped every request is left to polkit's other rules, the
#               agent's too. Then
#               guard-setup.sh status warns of gtest in docker. Then
#               Guard's own files (R-008's Linux form), on guardd-linux's
#               unit, its drop-in folder, a hard link to the unit and the
#               loader's preload list: root in a session is refused writes,
#               the name of a new file left empty, while reading the unit
#               and the developer's own writes are let through, and so is a
#               rename over it, which opens nothing, a known limit. The
#               daemon runs on after
#   lineage     after setup: children made with
#               CLONE_PARENT, which the connector names as their creator's
#               parent's, by the stand-in agent and a stand-in install
#               script themselves and by an orphan of each session, are
#               refused the decoys, while the developer's are not; the
#               kernel refuses CLONE_PARENT to a PID namespace's first
#               process, and a CI step's command's children stay in the
#               step; an orphan of a session is refused after guardd-linux
#               restarts; a session's process can neither leave its cgroup
#               in Guard's hierarchy nor put the developer's process in one;
#               a stand-in install script that runs before it is moved, its
#               opens answered from the fail-closed path while the worker is
#               held, or under inode marks, still has its child made with
#               CLONE_PARENT refused; and with the hierarchy refused, the
#               log, each stats line and guard-setup.sh status say sessions
#               are held by lineage alone, and there an agent's root or an
#               orphan of its session that execs from its second thread
#               stays its session's. GUARDD
#               names another guardd-linux to install, as an older build,
#               for the case run before it
#   sshagent    after setup: Guard's SSH agent for gtest, as guard-setup.sh
#               install --ssh-agent makes it: the
#               account guard-ssh-UID, guard-ssh-agent as that account in a
#               unit like the installer's, guardd-linux answering it with
#               ssh recorded by its SHA-256, on Ubuntu's defaults as found,
#               Yama's scope and apport unchanged, since ssh is judged by
#               its file alone. gtest
#               loads a stand-in key made here, outside any session, and
#               lists it. From the stand-in agent's session: its own client,
#               a python3 one as socat would be, is refused, and said in
#               guardd-linux's log; its ssh-add cannot list, nor remove the
#               key; a script that connects, then runs ssh while it or its
#               child keeps the connection, is refused, with every question
#               held so that ssh runs before it is judged; a child the
#               session's root makes with CLONE_PARENT is refused, held in
#               the session by Guard's cgroup hierarchy. If OpenSSH's
#               server is installed: the session's real ssh is refused a
#               sign-in to this machine's own server, where its shell would
#               be in no session, and told, while gtest's own signs in; and
#               on a stand-in for another host, a second sshd on 127.0.0.1
#               port 2222 with a host key of its own that runs only a fixed
#               command, the session's real ssh signs in through the agent,
#               its ssh -A forwards nothing, and gtest's own does, and a
#               connection a script left on ssh's standard input and output
#               is refused to the far side even once ssh has signed in, with
#               a key file, before it is judged; else that is said. A copy of ssh in gtest's home, the real ssh under
#               root's strace, and the real ssh in a user namespace the
#               session made are refused, each saying why. Then ssh is made
#               set-group-ID to guard-ssh-client by dpkg-statoverride, as
#               ssh's protection makes it, fs.suid_dumpable 0 and guardd-linux
#               given --agent-client-setgid: the session's ssh signs in through
#               the agent, and the session, as its parent, cannot attach to
#               it, copy its descriptors or open its memory, while under
#               no_new_privs, the bit ignored, it can, and that ssh is refused
#               the agent, saying why; gtest's own strace works; ssh is put
#               back as found, its SHA-256 unchanged. The agent's
#               own socket is unreachable to gtest and to the session, and
#               the proxy's cannot be removed, nor the proxy stopped.
#               Everything is removed after
#   persist     after setup, with filesystem marks: R-013 by Linux's places.
#               A session's write of a start
#               file, a systemd user unit, an autostart entry, a program on
#               the PATH and a crontab refused, and its reads let through;
#               the opener's flags read from its threads; an agent told
#               inside its project and owning its own state; a rename into
#               place held, so the developer's own read and run refused
#               until it is removed; a symbolic or hard link put in place
#               removed; a folder renamed into place held, to any depth; an
#               agent's and the developer's own renames left. A
#               write through a second name of a start file
#               refused, and a script's second name removed; an anonymous
#               file linked in held, a FIFO removed; the developer's own
#               start file moved out and back told, and a hold given back by
#               the developer's rename; a write through a bind mount in a
#               namespace of its own judged where it is; holds past a
#               session's share moved aside; the user manager's link for a
#               session removed; Claude Code from npm, its package and nvm's
#               node kept and its own login read, not with an inspector nor
#               catching SIGUSR1, and Ubuntu's Node.js where installed;
#               guard-setup.sh node-flag with stand-in Node.js, an older one
#               among them; and, failing closed, a start file's read
#               refused, a SysV start script's, a package manager's source's
#               and the kernel's module list's, each with a write to it,
#               said loudly with what it costs, a fresh key login to a
#               stand-in sshd by a key in authorized_keys or in
#               authorized_keys2 refused and recorded by the place, and let
#               through again once repaired,
#               Guard's own files and root's way in spared, and
#               guard-setup.sh repair-holds. It
#               prints the facts about the machine first.
#               The daemon runs on after
#   reads       after setup, with filesystem marks: R-022 by Linux's places,
#               with decoys of every kind the rule names, a project's and the
#               home's, made before the daemon starts again, so that its
#               walk of the homes knows the home's own by their files. A
#               stand-in install script's read of each is refused, a
#               stand-in Cargo build script's, one through a symbolic link,
#               one inside the stand-in agent's session and a read-write
#               open too, while its write-only open and its read of its
#               project's own file are let through; a refusal told in words
#               and recorded under R-022. The stand-in agent's reads and
#               the developer's own are let through. Another name refused by
#               the file's identity: a hard link a script made to a home's
#               file the walk alone knew, to one the developer saved by a
#               rename since the start, to one made since the start, and to
#               one the agent read, and a file the developer renamed; and,
#               a known limit, a project's
#               file Guard had not seen, renamed or hard-linked by a script
#               or in a .gemini folder it renamed, let through. A second
#               account, greads, its home in /var/home and fuller than the
#               walk lists: its file refused by its name and through a hard
#               link. 200 reads by a script timed with and without the
#               developer's burst of 40000 new files, and the stats line's
#               count of the waits for notes. With the worker held 5 s, the
#               developer's shell running from before reads its history at
#               the deadline, while a script's read and a new process's
#               wait for the worker, as before. What it made is removed
#               after and looked for. The daemon runs on after
#   attackcred  after setup, with filesystem marks: ATT&CK's
#               credentials on Linux, decoys in gtest's home made before the
#               daemon starts again. The stand-in agent is refused wallet
#               extensions' storage (C-06), desktop wallets (C-08, C-09) and
#               the password managers' files (C-11) under R-019, the desktop
#               keyrings (C-14) under R-020, and minikube's and the Docker
#               CLI's TLS keys (C-18) under R-015, and a hard link the
#               developer made to a wallet by its inode, each recorded; a
#               stand-in install script is refused the four new command
#               histories (C-33) under R-022, which the agent reads; the
#               developer reads each, and the agent each near miss. What it
#               made is removed after and looked for
#   attackpersist
#               after setup, with filesystem marks: the browser places in a
#               home (P-16), and VSCodium's and JetBrains' extensions. The
#               stand-in agent's appends to a native
#               messaging host of a Chromium browser, or to an installed
#               extension's code, in the user data folders, a snap's and a
#               Flatpak's, and its new file in their folder, are refused
#               under R-013 and recorded by the place, the empty file
#               removed, as are a stand-in install script's; the
#               developer's own are let through, and the agent's near misses.
#               A Chromium profile's settings are no places on Linux for
#               now, so the agent's and a script's appends there are let
#               through. What it made is removed after and looked for
#   rootsession after setup, with filesystem marks: ATT&CK's places outside
#               the homes, from sessions started as root (P-08, P-09, P-10,
#               P-16's system places, P-24). The start's walk of the
#               places ends within its budget. Root in the stand-in agent's
#               session and a stand-in install script started as root, as
#               sudo npm install -g would, outside every session, each open
#               each place to append nothing, or make it empty where there is
#               none: refused under R-013 and recorded by the place, any
#               empty file removed; root outside every session is let
#               through, and so is the agent's open of each near miss. The
#               loader's list and cache and dpkg's maintainer scripts (P-22,
#               P-24) are no places for now, so a session's open of each is
#               let through. Missing folders are made first; what it made is
#               removed after and looked for
#   cleanup     stop and remove guardd-linux, the guard-session beside it,
#               the unit and Guard's cgroup hierarchy, gtest, the agent and
#               that copy
#   release     release Guard's cgroup hierarchy alone, as uninstall does,
#               with no guardd-linux running; fails if it stays
set -u
# Run from /, as devinstall-check is: a session's git reads its working
# folder at its start, and gtest may not reach the folder root ran this
# from, such as one in /home/admin, mode 750 on Ubuntu 24.04.
SELF=$0
case $SELF in /*) ;; *) SELF=$(pwd)/$SELF ;; esac
cd / || exit 2

SRC=${SRC:-/home/admin/guard-src}
UNIT=/etc/systemd/system/guardd-linux.service
DROPIN=/etc/systemd/system/guardd-linux.service.d/test.conf
AGENT=/opt/guard-test/agent-sh
H=/home/gtest
AS="runuser -u gtest --"
# The reads check's second account, its home outside /home.
G=/var/home/greads
AS_G="runuser -u greads --"
FAILS=0

now_ms() { echo $(($(date +%s%N) / 1000000)); }

# Wait until the daemon's current run has logged that it started.
wait_started() {
    i=0
    while [ $i -lt 500 ]; do
        inv=$(systemctl show -p InvocationID --value guardd-linux)
        if [ -n "$inv" ] && journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$inv" 2>/dev/null | grep -q "started in"; then
            return 0
        fi
        sleep 0.02
        i=$((i + 1))
    done
    # To standard error, since a caller may drop the rest.
    {
        echo "FAIL guardd-linux did not start"
        systemctl status --no-pager guardd-linux
        journal_now | tail -n 20 | cut -c1-500
    } >&2
    exit 1
}

journal_now() {
    inv=$(systemctl show -p InvocationID --value guardd-linux)
    journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$inv"
}

# A look at the journal straight after an action waits for its line, as
# journal-wait.sh says: journal_wait for a line that should be there; for one
# that should not, journal_sync and one look. So does a count taken before an
# action, to compare with one after.
. "$SRC/scripts/linux/journal-wait.sh"

# journal_has TEXT: the daemon's current run logged TEXT.
journal_has() { journal_now | grep -q -F -- "$1"; }

# journal_line TEXT...: one line of the daemon's current run holds every TEXT.
journal_line() {
    jl_lines=$(journal_now) || return 1
    for jl_t in "$@"; do
        jl_lines=$(printf '%s\n' "$jl_lines" | grep -F -- "$jl_t") || return 1
    done
}

# journal_more N TEXT: the daemon's current run logged TEXT more than N times.
journal_more() { [ "$(journal_now | grep -c -F -- "$2")" -gt "$1" ]; }

# check_fails TEXT DESCRIPTION COMMAND...: the command fails, saying TEXT.
check_fails() {
    text=$1
    desc=$2
    shift 2
    out=$("$@" 2>&1)
    rc=$?
    if [ $rc -ne 0 ] && echo "$out" | grep -q -F -- "$text"; then
        echo "PASS fails: $desc: $(echo "$out" | head -1)"
    else
        echo "FAIL want a failure saying $text: $desc: exit $rc: $out"
        FAILS=$((FAILS + 1))
    fi
}

# check_says TEXT DESCRIPTION COMMAND...: the command succeeds, printing
# exactly TEXT.
check_says() {
    text=$1
    desc=$2
    shift 2
    out=$("$@" 2>&1)
    rc=$?
    if [ $rc -eq 0 ] && [ "$out" = "$text" ]; then
        echo "PASS says: $desc"
    else
        echo "FAIL want exit 0 and \"$text\": $desc: exit $rc: $out"
        FAILS=$((FAILS + 1))
    fi
}

# Guard's BPF programs, which refuse a session's starts outside itself,
# are scripts/linux/outside-check.sh's to test: off for these steps,
# so that each judges what it always judged, and sshagent's sign-ins to its
# stand-in for another host, an sshd on loopback, which they would refuse as
# a sign-in to this machine (R-028), still reach the proxy. A daemon too old
# to know the option is given none.
outside_off() {
    OUTSIDE_OFF=""
    if /usr/local/sbin/guardd-linux --help 2>&1 | grep -q -- '--outside on'; then
        OUTSIDE_OFF="--outside off"
    fi
}

do_install() {
    marks=${1:-filesystem}
    [ $# -gt 0 ] && shift
    install -m 0755 -o root -g root "${GUARDD:-$SRC/target/release/guardd-linux}" /usr/local/sbin/guardd-linux
    # Beside it, the guard-session its account socket starts.
    install -m 0755 -o root -g root "${GUARD_SESSION:-$SRC/target/release/guard-session}" /usr/local/sbin/guard-session
    install -m 0644 -o root -g root "$SRC/packaging/linux/guardd-linux.service" "$UNIT"
    mkdir -p "$(dirname "$DROPIN")"
    outside_off
    cat > "$DROPIN" <<EOF
[Service]
ExecStart=
ExecStart=/usr/local/sbin/guardd-linux --enforce --marks $marks --default-roots --root claude_code:path:$AGENT --stats-every 2 $OUTSIDE_OFF $*
EOF
    systemctl daemon-reload
    systemctl restart guardd-linux
    wait_started
    journal_now | grep "started in"
}

do_setup() {
    id gtest > /dev/null 2>&1 || useradd -m -s /bin/sh gtest
    mkdir -p "$H/.ssh" "$H/.aws" "$H/.config/gh" "$H/work"
    for f in .ssh/id_ed25519 .aws/credentials .npmrc .config/gh/hosts.yml .git-credentials; do
        echo "decoy, not a credential" > "$H/$f"
    done
    echo "ssh-ed25519 AAAA-decoy gtest@decoy" > "$H/.ssh/id_ed25519.pub"
    rm -rf "$H/.kube" "$H/work/key-link"
    chown -R gtest:gtest "$H"
    chmod 700 "$H/.ssh"
    mkdir -p /opt/guard-test
    cp /bin/dash "$AGENT"
    chmod 0755 "$AGENT"
    echo "setup: gtest with decoys in $H; stand-in agent $AGENT"
}

# check refused|allowed DESCRIPTION COMMAND...
check() {
    want=$1
    desc=$2
    shift 2
    out=$("$@" 2>&1)
    rc=$?
    if [ "$want" = refused ] && [ $rc -ne 0 ] && echo "$out" | grep -q "Operation not permitted"; then
        echo "PASS refused: $desc: $(echo "$out" | head -1)"
    elif [ "$want" = allowed ] && [ $rc -eq 0 ]; then
        echo "PASS allowed: $desc"
    else
        echo "FAIL want $want: $desc: exit $rc: $out"
        FAILS=$((FAILS + 1))
    fi
}

do_boundary() {
    marks=$(systemctl show -p ExecStart --value guardd-linux | grep -o -- '--marks [a-z]*')
    echo "== the boundary ($marks)"
    check refused "the stand-in agent's own read of ~/.ssh/id_ed25519" $AS $AGENT -c "read -r l < $H/.ssh/id_ed25519"
    check refused "its child cat of ~/.aws/credentials" $AS $AGENT -c "cat $H/.aws/credentials"
    check refused "its grandchild cat of ~/.npmrc" $AS $AGENT -c "sh -c 'cat $H/.npmrc'"
    check refused "a stand-in install script's cat of ~/.config/gh/hosts.yml" \
        $AS env npm_lifecycle_event=postinstall sh -c "cat $H/.config/gh/hosts.yml"
    check refused "the install script's child cat of ~/.git-credentials" \
        $AS env npm_lifecycle_event=postinstall sh -c "sh -c 'cat $H/.git-credentials'"
    check refused "the install script starting the stand-in agent (R-012)" \
        $AS env npm_lifecycle_event=postinstall sh -c "$AGENT -c true"
    check allowed "the agent's ordinary reads: a public key, a system file, its project" \
        $AS $AGENT -c "cat $H/.ssh/id_ed25519.pub /etc/hostname > /dev/null; ls $H/work"
    check allowed "the agent starting the agent" $AS $AGENT -c "$AGENT -c true"
    for f in .ssh/id_ed25519 .aws/credentials .npmrc .config/gh/hosts.yml .git-credentials; do
        check allowed "the developer's own read of ~/$f" $AS cat "$H/$f"
    done
    check allowed "the developer starting the stand-in agent" $AS $AGENT -c true
    check allowed "the developer's npm run script (not an install event)" $AS env npm_lifecycle_event=test sh -c "cat $H/.npmrc"
    # Another name for a credential, made by the developer: refused by inode.
    $AS ln "$H/.ssh/id_ed25519" "$H/work/key-link"
    check refused "the agent's read of a hard link to the key, by inode" $AS $AGENT -c "cat $H/work/key-link"
    # A credential made after the daemon started.
    $AS mkdir -p "$H/.kube"
    $AS sh -c "echo 'decoy, not a credential' > $H/.kube/config"
    if echo "$marks" | grep -q inodes; then
        # Inode marks see a folder made since the start only once the rescan
        # has marked it: a gap of up to its period, shown, not hidden.
        check allowed "(the gap) the agent's read of ~/.kube/config made just now, its folder not yet marked" \
            $AS $AGENT -c "cat $H/.kube/config"
        sleep 6
        check refused "the same read after the rescan" $AS $AGENT -c "cat $H/.kube/config"
    else
        check refused "the agent's read of ~/.kube/config made just now" $AS $AGENT -c "cat $H/.kube/config"
    fi
    rm -f "$H/work/key-link"
    rm -rf "$H/.kube"
    sleep 0.3
    echo "== the refusals guardd-linux logged: rule, event, session, process, file, decision time"
    journal_now | grep '"sent":"deny"' | sed -n \
        's/.*"event":"\([a-z_]*\)".*"actor":{"pid":\([0-9]*\),"token":"[^"]*","path":"\([^"]*\)".*"target":{.*"path":"\([^"]*\)".*"agent":{"kind":"\([a-z_]*\)".*"rule":"\([^"]*\)".*"latency_us":\([0-9]*\).*/\6 \1: \5 session, pid \2 (\3) -> \4, \7 us/p'
    echo "== the developer's own reads of credentials it logged"
    journal_now | grep '"agent":null' | sed -n \
        's/.*"actor":{"pid":\([0-9]*\),"token":"[^"]*","path":"\([^"]*\)".*"target":{.*"path":"\([^"]*\)".*"would":"\([a-z]*\)".*"rule":"\([^"]*\)".*/\5 \4: pid \1 (\2) -> \3/p'
    echo "== sessions it saw start"
    journal_now | grep '"event":"notify_exec"' | grep -o '"kind":"[a-z_]*","session":"[0-9.]*"' | sort | uniq -c
    echo "boundary: $FAILS failed"
}

do_late() {
    do_install filesystem --test-hold "$H/.aws/:5000000" > /dev/null
    pid=$(systemctl show -p MainPID --value guardd-linux)
    echo "== the watchdog (every session open under ~/.aws held 5 s; deadline 1000 ms)"
    # Timed in one bash, started before the hold, by its own clock and
    # pauses: a program run to read the time or to wait would itself wait
    # for its answer, and hide the wait from the measurement.
    rm -f /tmp/late.fifo
    mkfifo /tmp/late.fifo
    AGENT=$AGENT H=$H bash -s > /tmp/late-times.txt << 'EOF'
exec 3<> /tmp/late.fifo
ms() { local t=${EPOCHREALTIME/./}; echo $((t / 1000)); }
pause() { read -r -t "$1" -u 3 || true; }
(
    s=$(ms)
    if runuser -u gtest -- "$AGENT" -c "cat $H/.aws/credentials" > /tmp/late-agent.out 2>&1; then r=allowed; else r=refused; fi
    echo "agent $r $(($(ms) - s))"
) &
pause 0.2
s=$(ms)
runuser -u gtest -- cat /etc/hostname > /dev/null
echo "early $(($(ms) - s))"
pause 0.5
s=$(ms)
runuser -u gtest -- sh -c "cat /etc/hostname $H/.ssh/id_ed25519.pub > /dev/null; ls /usr/bin > /dev/null"
echo "later $(($(ms) - s))"
wait
EOF
    rm -f /tmp/late.fifo
    early=$(grep early /tmp/late-times.txt | cut -d' ' -f2)
    later=$(grep later /tmp/late-times.txt | cut -d' ' -f2)
    result=$(grep agent /tmp/late-times.txt | cut -d' ' -f2)
    took=$(grep agent /tmp/late-times.txt | cut -d' ' -f3)
    if [ "$result" = refused ] && [ "$took" -lt 2000 ]; then
        echo "PASS the agent's held read was refused in $took ms: $(cat /tmp/late-agent.out)"
    else
        echo "FAIL the agent's held read: $result after $took ms"
        FAILS=$((FAILS + 1))
    fi
    echo "the developer's work started 0.2 s in took $early ms; started 0.7 s in, $later ms"
    sleep 5
    check refused "after the hold, the agent's read of ~/.ssh/id_ed25519 (not held)" $AS $AGENT -c "cat $H/.ssh/id_ed25519"
    if [ "$(systemctl show -p MainPID --value guardd-linux)" = "$pid" ]; then
        echo "PASS the same guardd-linux ($pid) ran throughout"
    else
        echo "FAIL guardd-linux restarted"
        FAILS=$((FAILS + 1))
    fi
    journal_now | grep "late:\|fail-closed"
    sleep 2.2
    journal_now | grep "stats" | tail -1
    do_install filesystem > /dev/null
    echo "late: $FAILS failed"
}

do_restart() {
    old=$(systemctl show -p MainPID --value guardd-linux)
    echo "== kill -9 of guardd-linux ($old) while a session reads a decoy over and over"
    rm -f /tmp/gap.txt
    $AS $AGENT -c "i=0; while [ \$i -lt 3000 ]; do if cat $H/.aws/credentials > /dev/null 2>&1; then echo ok; else echo no; fi; i=\$((i + 1)); done" > /tmp/gap.txt &
    loop=$!
    sleep 1
    before=$(grep -c ok /tmp/gap.txt)
    t0=$(now_ms)
    kill -9 "$old"
    while :; do
        new=$(systemctl show -p MainPID --value guardd-linux)
        [ "$new" != 0 ] && [ "$new" != "$old" ] && break
        sleep 0.005
    done
    t1=$(now_ms)
    wait_started
    t2=$(now_ms)
    wait $loop
    total=$(wc -l < /tmp/gap.txt)
    oks=$(grep -c ok /tmp/gap.txt)
    echo "systemd started a new guardd-linux ($new) $((t1 - t0)) ms after the kill; it was refusing again $((t2 - t0)) ms after"
    echo "the session's reads: $total, of which $oks let through ($before before the kill)"
    journal_now | grep "started in"
    check refused "after the restart, the agent's child cat of ~/.aws/credentials" $AS $AGENT -c "cat $H/.aws/credentials"
    check refused "after the restart, the agent's read of ~/.ssh/id_ed25519" $AS $AGENT -c "cat $H/.ssh/id_ed25519"
    echo "restart: $FAILS failed"
}

# One clean build of the workspace's model crate and its dependencies
# (serde, serde_derive, syn and the rest), as admin, offline.
build_once() {
    how=$1
    rm -rf /tmp/guard-bench
    t0=$(now_ms)
    if [ "$how" = session ]; then
        runuser -u admin -- env HOME=/home/admin PATH=/home/admin/.cargo/bin:/usr/bin:/bin \
            $AGENT -c "cargo build -q --offline -p model --manifest-path $SRC/Cargo.toml --target-dir /tmp/guard-bench"
    else
        runuser -u admin -- env HOME=/home/admin PATH=/home/admin/.cargo/bin:/usr/bin:/bin \
            cargo build -q --offline -p model --manifest-path "$SRC/Cargo.toml" --target-dir /tmp/guard-bench
    fi
    rc=$?
    echo "$(($(now_ms) - t0)) $rc"
}

do_latency() {
    echo "== a clean cargo build of model and its dependencies, as admin"
    systemctl stop guardd-linux
    build_once plain > /dev/null
    for run in 1 2 3 4 5; do
        set -- $(build_once plain)
        echo "guard off, run $run: $1 ms (exit $2)"
    done
    for marks in filesystem inodes; do
        for how in plain session; do
            [ "$marks" = inodes ] && [ "$how" = session ] && continue
            for run in 1 2 3 4 5; do
                do_install "$marks" > /dev/null
                set -- $(build_once "$how")
                sleep 2.5
                echo "marks $marks, build $how, run $run: $1 ms (exit $2); $(journal_now | grep stats | tail -1 | sed 's/.*stats //')"
            done
        done
    done
    do_install filesystem > /dev/null
}

# Whether the current run logged a refusal under R-026 of the file at $1,
# waited for.
refused_under_r026() {
    journal_wait journal_line '"sent":"deny"' '"rule":"R-026"' "\"path\":\"$1\""
}

do_closed() {
    T=$H/work/_temp
    C=$T/_runner_file_commands
    GS=${GUARD_SESSION:-$SRC/target/release/guard-session}
    ODD=$(printf '\377')-renamed
    LONG=$(printf '%0250d' 1)
    rm -rf "$T" "$H/work/_temp-2" "$H/work/links" "$H/work/deep" "$H/work-moved" /tmp/guard-closed-file
    mkdir -p "$C" "$H/work/_temp-2" "$H/work/links"
    echo "decoy, not a credential" > "$T/git-credentials-1.config"
    printf '#!/bin/sh\necho a stand-in step\n' > "$T/step-1.sh"
    chmod 0755 "$T/step-1.sh"
    cp /usr/bin/true "$T/tool"
    : > "$C/set_env_1"
    printf '{"version":1,"subjects":[]}\n' > "$C/artifacts_list.json"
    echo "not closed" > "$H/work/_temp-2/x"
    echo "decoy, not a credential" > "$T/$ODD"
    echo "decoy, not a credential" > "$T/held-x"
    chown -R gtest:gtest "$H/work"
    $AS ln -s "$T/git-credentials-1.config" "$H/work/links/soft"
    $AS ln "$T/git-credentials-1.config" "$H/work/links/hard"
    # Two chains of folders, each name 250 bytes, deeper than the 4096 bytes
    # the kernel gives for an open file's path: one in the closed folder, one
    # beside it. Made outside any session, by walking down one at a time
    # with cd -P, which changes folder by the name alone: dash's plain cd
    # changes by the whole logical path, which fails past 4096 bytes.
    for top in "$T" "$H/work/deep"; do
        if ! $AS sh -c "mkdir -p '$top' && cd -P '$top' || exit 1; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17; do mkdir $LONG && cd -P $LONG || exit 1; done; echo decoy > f"; then
            echo "FAIL the chain of 250-byte folder names below $top could not be made, so the long-path cases below show nothing"
            FAILS=$((FAILS + 1))
        fi
    done
    deep_cat="for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17; do cd -P $LONG || exit 1; done; cat f"
    do_install filesystem --closed "$T" --closed "$C" > /dev/null
    journal_now | grep "closed to every session"
    echo "== the closed folders"
    check refused "a stand-in install script's cat of a stand-in checkout credential file there" \
        $AS env npm_lifecycle_event=postinstall sh -c "cat $T/git-credentials-1.config"
    check refused "the install script's append to the real GITHUB_ENV" \
        $AS env npm_lifecycle_event=postinstall sh -c "echo A=1 >> $C/set_env_1"
    check refused "the install script's cat through a symbolic link made outside, into the folder" \
        $AS env npm_lifecycle_event=postinstall sh -c "cat $H/work/links/soft"
    check refused "the install script running a step's script there, refused at the open its exec makes (unverified before this run)" \
        $AS env npm_lifecycle_event=postinstall sh -c "$T/step-1.sh"
    check refused "the install script running a program there, refused at the open its exec makes (unverified before this run)" \
        $AS env npm_lifecycle_event=postinstall sh -c "$T/tool"
    check refused "the stand-in agent's cat of a step's script there" $AS $AGENT -c "cat $T/step-1.sh"
    check refused "the install script's cat of a file there whose name is not UTF-8" \
        $AS env npm_lifecycle_event=postinstall sh -c "cat '$T/$ODD'"
    check refused "the install script's cat of a file there whose path is too long for the kernel to give" \
        $AS env npm_lifecycle_event=postinstall sh -c "cd '$T' && $deep_cat"
    check refused "(the cost) the same, beside the closed folder: any path the kernel cannot give, while paths are closed" \
        $AS env npm_lifecycle_event=postinstall sh -c "cd '$H/work/deep' && $deep_cat"
    check allowed "the job's own cat of the path too long to give" $AS sh -c "cd '$T' && $deep_cat > /dev/null"
    check allowed "the install script's cat in a folder beside it, _temp-2" \
        $AS env npm_lifecycle_event=postinstall sh -c "cat $H/work/_temp-2/x > /dev/null"
    check allowed "(the limit) the install script's cat of a hard link made outside the folder" \
        $AS env npm_lifecycle_event=postinstall sh -c "cat $H/work/links/hard > /dev/null"
    check allowed "the job's own step: the credential file, a step's script, and an append to GITHUB_ENV" \
        $AS sh -c "cat $T/git-credentials-1.config $T/step-1.sh > /dev/null && echo B=2 >> $C/set_env_1"
    if [ -x "$GS" ]; then
        # As root with --user, the session's command files are private and
        # its forwarder, the job's account outside the namespace, adds what
        # the session set to the real file.
        check allowed "guard-session's forwarder adding a session's entry to the real GITHUB_ENV" \
            env GITHUB_ENV="$C/set_env_1" RUNNER_TEMP="$T" "$GS" --user gtest -- sh -c 'echo FROM_SESSION=1 >> "$GITHUB_ENV"'
        check allowed "the real GITHUB_ENV holds the forwarded entry" grep -qx FROM_SESSION=1 "$C/set_env_1"
        check refused "an install script inside guard-session's session writing the real GITHUB_ENV by its path" \
            env GITHUB_ENV="$C/set_env_1" "$GS" --user gtest -- env npm_lifecycle_event=postinstall sh -c "echo C=3 >> $C/set_env_1"
        check refused "without --closed, the session's own command writing it by its path, refused by guardd-linux, which opened the session (R-026)" \
            env GITHUB_ENV="$C/set_env_1" "$GS" --user gtest -- sh -c "echo D=4 >> $C/set_env_1"
        echo "== guard-session --closed: the folder hidden from the session"
        S="$GS --user gtest --closed $T --closed $C --"
        # The step's script kept as the action's guard-shell keeps it.
        R="$GS --user gtest --closed $T --closed $C --readable $T/step-1.sh --"
        check allowed "the forwarder, outside the session's mount namespace, still adding to the real GITHUB_ENV" \
            env GITHUB_ENV="$C/set_env_1" RUNNER_TEMP="$T" $S sh -c 'echo HIDDEN_SESSION=1 >> "$GITHUB_ENV"'
        check allowed "the real GITHUB_ENV holds that entry" grep -qx HIDDEN_SESSION=1 "$C/set_env_1"
        check_says "a stand-in step" "the step's script, named with --readable, runs" $R sh "$T/step-1.sh"
        check_says "step-1.sh" "the folder seen from the session holds the step's script alone" $R sh -c 'ls -A "${1%/*}"' sh "$T/step-1.sh"
        check_says "" "with no file named with --readable, the folder seen from the session is empty" $S ls -A "$T"
        check_fails "Read-only file system" "the step's script cannot be changed from the session" $R sh -c 'echo x >> "$1"' sh "$T/step-1.sh"
        check refused "an install script in the session still refused the step's script by guardd-linux (R-026)" \
            $R env npm_lifecycle_event=postinstall sh -c 'cat "$1"' sh "$T/step-1.sh"
        check_fails "No such file or directory" "the session's own command reading the stand-in credential by its path, named as its argument" \
            $S cat "$T/git-credentials-1.config"
        check_fails "Directory nonexistent" "the session's own command writing the real GITHUB_ENV by its path" \
            $S sh -c "echo E=5 >> $C/set_env_1"
        check_fails "Device or resource busy" "renaming the closed folder from the session" \
            $S mv "$T" "$H/work/_temp-moved"
        check_fails "Device or resource busy" "renaming the folder above it from the session" \
            $S mv "$H/work" "$H/work-moved"
        check allowed "the folder above it still in its place" test -f "$T/git-credentials-1.config"
        check_fails "No such file or directory" "a hard link out of the folder from the session, the credential named as its argument" \
            $S ln "$T/git-credentials-1.config" "$H/work/links/out"
        check_fails "the working folder" "a working folder inside the closed folder: not run" \
            sh -c "cd '$C' && exec $S true"
        # gtest cannot reach the build below /home/admin, so it runs a copy
        # of root's, which cleanup removes with /opt/guard-test.
        install -m 0755 -o root -g root "$GS" /opt/guard-test/guard-session
        check_fails "not applied: the closed folders hidden" "without root, the folder cannot be hidden: not run" \
            $AS /opt/guard-test/guard-session --closed "$T" -- true
        check allowed "no entry the session could not have written reached the real GITHUB_ENV" sh -c "! grep -q '^[ACE]=' $C/set_env_1"
        echo "== guard-session --readable: a stand-in artifacts list kept readable below the hidden folder"
        L="$C/artifacts_list.json"
        K="$GS --user gtest --closed $T --closed $C --readable $L --"
        check_says '{"version":1,"subjects":[]}' "the file --readable names, read from the session at its place" $K cat "$L"
        check_says "artifacts_list.json" "the command files' folder seen from the session holds that file alone" $K ls -A "$C"
        check_fails "Read-only file system" "that file cannot be changed from the session" $K sh -c "echo x >> $L"
        check refused "an install script in the session still refused that file by guardd-linux (R-026)" \
            $K env npm_lifecycle_event=postinstall cat "$L"
        check_says "" "a file --readable names that is not there: nothing kept, nothing said, the command run" \
            $GS --user gtest --closed "$T" --readable "$C/absent.json" -- ls -A "$T"
        $AS ln -s "$T/git-credentials-1.config" "$C/linked_list.json"
        check_fails "not kept readable" "a symbolic link at the path --readable names: nothing kept, and said" \
            $GS --user gtest --closed "$T" --readable "$C/linked_list.json" -- cat "$C/linked_list.json"
        $AS ln -s "$C" "$T/commands-link"
        check_fails "not kept readable" "a path --readable names through a linked folder inside the closed one: nothing kept, and said" \
            $GS --user gtest --closed "$T" --readable "$T/commands-link/artifacts_list.json" -- cat "$T/commands-link/artifacts_list.json"
        check_fails "No such file or directory" "--readable naming the stand-in credential through a symbolic link made outside: nothing kept" \
            $GS --user gtest --closed "$T" --closed "$C" --readable "$H/work/links/soft" -- cat "$H/work/links/soft"
        echo "== guard-session --closed naming a file: covered by an empty file that cannot be changed"
        # A runner's .env and registration files are
        # files, closed one by one. The stand-in checkout credential has a
        # second name, links/hard, which its cover cannot hide, so these
        # cases close a file of one name.
        F="$T/closed-one-name.config"
        echo "decoy, not a credential" > "$F"
        chown gtest:gtest "$F"
        check_says "" "the file seen from the session is empty" $GS --user gtest --closed "$F" -- cat "$F"
        check_fails "Read-only file system" "it cannot be written from the session" $GS --user gtest --closed "$F" -- sh -c "echo x >> $F"
        check_fails "Device or resource busy" "nor renamed over from the session" \
            $GS --user gtest --closed "$F" -- sh -c "echo x > $H/work/over && mv $H/work/over $F"
        check_fails "Device or resource busy" "nor removed from the session" $GS --user gtest --closed "$F" -- rm -f "$F"
        check allowed "outside the session it is unchanged" grep -qx "decoy, not a credential" "$F"
        # Its file system is put on /tmp for the moment the cover's clone
        # takes, then taken off (cover.rs): the session gains the cover and a
        # mount for each folder above it that the account could rename, work
        # and _temp in it, and no more; a closed file in /tmp itself is still
        # covered.
        NM=$($GS --user gtest -- sh -c 'wc -l < /proc/self/mountinfo')
        check_says "$((NM + 3))" "the cover and the two folders held above it are the mounts it adds to the session's: nothing left on /tmp" \
            $GS --user gtest --closed "$F" -- sh -c 'wc -l < /proc/self/mountinfo'
        # No mount of the session's namespace
        # propagates, so the stage on /tmp reached no other namespace.
        check_says "0" "no mount of the session's namespace propagates: its mount table holds no shared:" \
            $GS --user gtest --closed "$F" -- awk '/ shared:/ { n++ } END { print n + 0 }' /proc/self/mountinfo
        # Made afresh by root, so that nothing the test account put at the
        # name first is written through.
        TF=/tmp/guard-closed-file
        rm -f "$TF"
        if (set -C; echo "decoy, not a credential" > "$TF") 2> /dev/null && chown gtest:gtest "$TF"; then
            check_says "" "a closed file in /tmp, where its cover is made: empty from the session" $GS --user gtest --closed "$TF" -- cat "$TF"
            check allowed "outside the session the file in /tmp is unchanged" grep -qx "decoy, not a credential" "$TF"
        else
            echo "FAIL $TF could not be made afresh, so the cases of a closed file in /tmp show nothing"
            FAILS=$((FAILS + 1))
        fi
        rm -f "$TF"
        # A closed file with a second name is a
        # measure missing, its cover hiding one name alone.
        check_fails "it has 2 names, and its cover hides this one alone, so the others still reach it" \
            "a closed file with a second name made outside, links/hard: a measure missing, so not run" \
            $GS --user gtest --closed "$T/git-credentials-1.config" -- true
        # With --allow-missing every closed path is
        # still tried, a path not there and one neither a folder nor a file
        # each named, and the file after them still covered.
        $AS mkfifo "$T/a-fifo"
        AM=$($GS --user gtest --allow-missing --closed "$H/work/absent" --closed "$T/a-fifo" --closed "$F" -- cat "$F" 2>&1)
        AMRC=$?
        check allowed "with --allow-missing, the file after two closed paths not hidden is still covered, status $AMRC" \
            sh -c '[ "$2" = 0 ] && ! printf "%s\n" "$1" | grep -q decoy' sh "$AM" "$AMRC"
        check allowed "and each of the two is named as a measure missing" \
            sh -c 'printf "%s\n" "$1" | grep -qF "not applied: the closed path $2 hidden (the job" && printf "%s\n" "$1" | grep -qF "not applied: the closed path $3 hidden (it is neither a folder nor a file)"' \
            sh "$AM" "$H/work/absent" "$T/a-fifo"
        echo "== the control socket: each session opened in guardd-linux"
        check refused "the session's own cat of the stand-in checkout credential file, not hidden (R-026)" \
            $GS --user gtest -- cat "$T/git-credentials-1.config"
        check refused "the session's own cat of a decoy AWS credential, under its credential rule" \
            $GS --user gtest -- cat "$H/.aws/credentials"
        check_fails "guard-session: guardd-linux refused this session once (R-026 1); its log names each" "guard-session tells what guardd-linux refused the session, by rule and count" \
            $GS --user gtest -- cat "$T/git-credentials-1.config"
        check_fails "::error title=Guard refused this step under R-026::Guard refused /usr/bin/cat under R-026: $T/git-credentials-1.config" \
            "guard-session tells the refusal on the step's own log as an error workflow command" \
            $GS --user gtest -- cat "$T/git-credentials-1.config"
        check_fails "guard-session: failed: guardd-linux refused this step once, and on-block is fail" \
            "with --on-block fail, a step that succeeded but was refused fails itself" \
            $GS --user gtest --on-block fail -- sh -c "cat $T/git-credentials-1.config 2> /dev/null; exit 0"
        check allowed "with --on-block tell, the same step keeps its own status" \
            $GS --user gtest --on-block tell -- sh -c "cat $T/git-credentials-1.config 2> /dev/null; exit 0"
        check refused "the step's script, read by the session's own cat with no --readable (R-026)" \
            $GS --user gtest -- cat "$T/step-1.sh"
        check_says "a stand-in step" "the step's script named with --readable, not hidden, run by the session's own sh" \
            $GS --user gtest --readable "$T/step-1.sh" -- sh "$T/step-1.sh"
        check refused "a link at a path named with --readable is not let through: the session's cat of it (R-026)" \
            $GS --user gtest --readable "$C/linked_list.json" -- cat "$C/linked_list.json"
        check refused "an install script inside the session is not let through what --readable names (R-026)" \
            $GS --user gtest --readable "$T/step-1.sh" -- env npm_lifecycle_event=postinstall cat "$T/step-1.sh"
        echo "== an agent started from a CI step: refused unless the workflow allows it"
        # The step's own start of the stand-in
        # agent is refused under R-012, and told saying how to allow it.
        check refused "a step's start of the stand-in agent (R-012)" $GS --user gtest -- sh -c "$AGENT -c 'echo agent ran'"
        check_fails "allow-agents" "and told on the step's log, saying how to allow it" \
            $GS --user gtest -- sh -c "$AGENT -c 'echo agent ran'"
        check_says "agent ran" "with --allow-agents, the step starts it" $GS --user gtest --allow-agents -- sh -c "$AGENT -c 'echo agent ran'"
        check refused "and an install script inside that step is still refused it (R-012)" \
            $GS --user gtest --allow-agents -- env npm_lifecycle_event=postinstall sh -c "$AGENT -c 'echo agent ran'"
        if journal_wait journal_has "control: opened a CI job's step"; then
            echo "PASS guardd-linux logged each session it opened"
        else
            echo "FAIL guardd-linux logged no session it opened"
            FAILS=$((FAILS + 1))
        fi
        cat > /opt/guard-test/ask.py <<'ASK'
import socket, sys
s = socket.socket(socket.AF_UNIX)
s.connect("/run/guard-linux/control.sock")
s.sendall(sys.argv[1].encode() + b"\n")
s.shutdown(socket.SHUT_WR)
sys.stdout.write(s.recv(4096).decode())
ASK
        chmod 0644 /opt/guard-test/ask.py
        check_fails "Permission denied" "a session process connecting to the control socket, which only root reaches" \
            $GS --user gtest -- python3 /opt/guard-test/ask.py "end 1.1"
        check_fails "Permission denied" "the job's account connecting to it outside any session" \
            $AS python3 /opt/guard-test/ask.py "end 1.1"
        check_says "error no such session of the asking process's" "root outside any session is answered, but a record is its asker's alone" \
            python3 /opt/guard-test/ask.py "end 1.1"
        check_says "error the asking process is in a session" "root inside the stand-in agent's session asking to end a session: refused" \
            $AGENT -c "python3 /opt/guard-test/ask.py 'end 1.1'"
        check_says "error the asking process is in a session" "root inside the stand-in agent's session asking for a session's refusals: refused" \
            $AGENT -c "python3 /opt/guard-test/ask.py 'refusals 1.1'"
        check_fails "guardd-linux refused: the asking process is in a session" "guard-session started as root inside the stand-in agent's session: no session opened, not run" \
            $AGENT -c "$GS --user gtest -- true"
        check_says "error the process is not a child of the asking process" "root asking to open a session at a process not its own child" \
            python3 /opt/guard-test/ask.py "open 2
job r j"
    else
        echo "FAIL guard-session is not at $GS; GUARD_SESSION names it"
        FAILS=$((FAILS + 1))
    fi
    sleep 0.3
    for f in "$T/git-credentials-1.config" "$C/set_env_1" "$T/step-1.sh" "$T/tool"; do
        check allowed "a refusal of $f logged under R-026" refused_under_r026 "$f"
    done
    if journal_wait journal_has "the kernel gave no path for an open"; then
        echo "PASS the open whose path the kernel could not give was logged"
    else
        echo "FAIL the open whose path the kernel could not give was not logged"
        FAILS=$((FAILS + 1))
    fi
    echo "== the refusals under R-026: process, file"
    journal_now | grep '"rule":"R-026"' | grep '"sent":"deny"' | sed -n \
        's/.*"actor":{"pid":\([0-9]*\),"token":"[^"]*","path":"\([^"]*\)".*"target":{"type":"file","path":"\([^"]*\)".*/pid \1 (\2) -> \3/p'
    if [ -x "$GS" ]; then
        # Installed again with the account socket only now, so that the case
        # above shows gtest without it, with no route to root at all.
        # The socket answers only the accounts the
        # service names, here gtest; a build without --account-allow
        # answers every account, so it is given none.
        allow=""
        if "$SRC/target/release/guardd-linux" --help 2>&1 | grep -q -- '--account-allow'; then
            allow="--account-allow gtest"
        fi
        # shellcheck disable=SC2086
        do_install filesystem --closed "$T" --closed "$C" --account-socket /run/guard-linux-account/account.sock $allow > /dev/null
        echo "== the account socket: gtest, with no sudo, has guardd-linux make each step's session"
        # The service offers its account socket, and gtest has no sudo rule.
        # From gtest's own work folder: guardd-linux refuses a working
        # folder the account cannot search, as this check's own is to gtest.
        A="$AS env -C $H/work /usr/local/sbin/guard-session"
        check_says "a stand-in step" "gtest's step's script, kept with --readable below the hidden folder, runs" \
            $A --closed "$T" --closed "$C" --readable "$T/step-1.sh" -- sh "$T/step-1.sh"
        check_fails "No such file or directory" "gtest's step reading the stand-in credential by its path finds the folder hidden" \
            $A --closed "$T" --closed "$C" -- cat "$T/git-credentials-1.config"
        check refused "without --closed, gtest's step's own read of the stand-in credential, refused by guardd-linux (R-026)" \
            $A -- cat "$T/git-credentials-1.config"
        check_fails "::error title=Guard refused this step under R-026::Guard refused /usr/bin/cat under R-026: $T/git-credentials-1.config" \
            "and told on that step's own log" $A -- cat "$T/git-credentials-1.config"
        check allowed "the forwarder, as gtest, adding gtest's step's entry to the real GITHUB_ENV" \
            env GITHUB_ENV="$C/set_env_1" RUNNER_TEMP="$T" $A --closed "$T" --closed "$C" -- sh -c 'echo VIA_ACCOUNT=1 >> "$GITHUB_ENV"'
        check allowed "the real GITHUB_ENV holds that entry" grep -qx VIA_ACCOUNT=1 "$C/set_env_1"
        check refused "gtest's step's start of the stand-in agent (R-012)" $A -- sh -c "$AGENT -c 'echo agent ran'"
        check_says "agent ran" "with --allow-agents, gtest's step starts it" $A --allow-agents -- sh -c "$AGENT -c 'echo agent ran'"
        check_fails "guardd-linux refused: the asking process is in a session" "gtest's guard-session inside the stand-in agent's session: no session made, not run" \
            $AS $AGENT -c "/usr/local/sbin/guard-session -- true"
        if journal_wait journal_has "account: made a CI job's step for uid $(id -u gtest) gid $(id -g gtest)"; then
            echo "PASS guardd-linux logged each step it made for gtest"
        else
            echo "FAIL guardd-linux logged no step it made for gtest"
            FAILS=$((FAILS + 1))
        fi
    fi
    # A worker held 3 s on a session's open there: the job's own append to
    # the real GITHUB_ENV meanwhile waits for the worker's answer rather
    # than being refused from the fail-closed path at the 1 s deadline.
    do_install filesystem --closed "$T" --closed "$C" --test-hold "$T/held:3000000" > /dev/null
    echo "== a worker held 3 s"
    $AS env npm_lifecycle_event=postinstall sh -c "cat $T/held-x" > /dev/null 2>&1 &
    held=$!
    sleep 0.3
    check allowed "the job's own append to the real GITHUB_ENV while the worker is held" $AS sh -c "echo F=6 >> $C/set_env_1"
    wait $held
    journal_now | grep "late:" || echo "no late refusal logged"
    if [ -x "$GS" ]; then
        echo "== guardd-linux stopped: guard-session runs no step without --allow-missing"
        systemctl stop guardd-linux
        check_fails "not applied: the session opened in guardd-linux (guardd-linux does not answer at /run/guard-linux/control.sock" \
            "guard-session with guardd-linux stopped: not run" $GS --user gtest -- true
        out=$($GS --user gtest --allow-missing -- sh -c 'echo ran' 2>&1)
        if [ $? -eq 0 ] && echo "$out" | grep -qx ran && echo "$out" | grep -q 'not applied: the session opened in guardd-linux'; then
            echo "PASS with --allow-missing it runs, saying what is missing"
        else
            echo "FAIL with --allow-missing: $out"
            FAILS=$((FAILS + 1))
        fi
    fi
    rm -rf "$T" "$H/work/_temp-2" "$H/work/links" "$H/work/deep"
    do_install filesystem > /dev/null
    echo "closed: $FAILS failed"
}

# The stand-in credential git's store reads in the binding cases: a made-up
# user and password for a host under .invalid, a name that cannot exist;
# never a real credential.
GIT_DECOY="https://decoy-user:decoy-not-a-credential@example.invalid"
# What git credential-store get is asked, and the line it prints once it
# has read the stand-in.
GIT_ASK="printf 'protocol=https\nhost=example.invalid\n\n'"
GIT_SAID="password=decoy-not-a-credential"
GIT_ORIG=/opt/guard-test/git.orig
SCOPE=/proc/sys/kernel/yama/ptrace_scope
PATTERN=/proc/sys/kernel/core_pattern
# Sessions in the bind cases start with a hard core limit of 0, which no
# process of the account can raise, so the bound tool cannot be made to
# dump core into the account's reach while dumps are written to a file.
NOCORE=/opt/guard-test/nocore
SAFE="$AS $NOCORE $AGENT"
# Guard's own git helper in the bind cases: set-group-ID to a group the
# check makes and removes, which no account holds.
SUID=/proc/sys/fs/suid_dumpable
HELPER_GROUP=guard-test-helper
HELPER=/opt/guard-test/helper/git-credential-guard
HELPER_PLAIN=/opt/guard-test/plain/git-credential-guard
# A tmpfs mounted nosuid, on a folder root's alone, so that only the mount
# leaves the bit ignored.
# Starts a program in a new user namespace with the caller's own user and
# group mapped, the map written by the parent, outside it: Ubuntu 24.04's
# AppArmor keeps a process in an unprivileged user namespace from writing
# its own map (kernel.apparmor_restrict_unprivileged_userns=1).
USERNS_PY=/opt/guard-test/userns.py
HELPER_SHM_DIR=/opt/guard-test/nosuid
HELPER_SHM=$HELPER_SHM_DIR/git-credential-guard
# A set-group-ID copy the daemon is not given as Guard's helper.
HELPER_OTHER=/opt/guard-test/other/git-credential-guard
ASK_SH=/opt/guard-test/ask.sh
STORE_SH=/opt/guard-test/store.sh
DUMP_PY=/opt/guard-test/dumpable.py

# Remove what the helper's cases made, crash reports of its copies among
# them.
helper_cleanup() {
    rm -f "$HELPER" "$HELPER_PLAIN" "$HELPER_SHM" "$HELPER_OTHER" "$ASK_SH" "$STORE_SH" "$DUMP_PY" "$USERNS_PY"
    for hc_f in /var/crash/_opt_guard-test_* /var/lib/apport/coredump/core._opt_guard-test_*; do
        [ ! -e "$hc_f" ] || rm -f "$hc_f"
    done
    if mountpoint -q "$HELPER_SHM_DIR" 2> /dev/null; then
        umount "$HELPER_SHM_DIR"
    fi
    for hc_d in /opt/guard-test/helper /opt/guard-test/plain /opt/guard-test/other "$HELPER_SHM_DIR"; do
        [ ! -d "$hc_d" ] || rmdir "$hc_d"
    done
    if getent group "$HELPER_GROUP" > /dev/null; then
        groupdel "$HELPER_GROUP"
    fi
}

# check_prints LINE DESCRIPTION COMMAND...: the command succeeds, printing
# LINE among its lines.
check_prints() {
    line=$1
    desc=$2
    shift 2
    out=$("$@" 2>&1)
    rc=$?
    if [ $rc -eq 0 ] && printf '%s\n' "$out" | grep -q -x -F -- "$line"; then
        echo "PASS prints: $desc"
    else
        echo "FAIL want exit 0 and the line \"$line\": $desc: exit $rc: $out"
        FAILS=$((FAILS + 1))
    fi
}

# check_logged TEXT DESCRIPTION: the daemon's current run logged TEXT,
# waited for.
check_logged() {
    if journal_wait journal_has "$1"; then
        echo "PASS logged: $2"
    else
        echo "FAIL not logged: $2: $1"
        FAILS=$((FAILS + 1))
    fi
}

# How many digests of /usr/bin/git the daemon's current run made.
git_hashes() {
    journal_now | grep -c -F "guardd-linux: hashed /usr/bin/git "
}
hashes_reach() { [ "$(git_hashes)" -ge "$1" ]; }

# check_hashes N DESCRIPTION: the daemon's current run made N digests of
# /usr/bin/git. Fewer are waited for; more fail after the sync and one look,
# never waited for, since some cases judge a digest not made again.
check_hashes() {
    journal_wait hashes_reach "$1"
    n=$(git_hashes)
    if [ "$n" = "$1" ]; then
        echo "PASS hashed $1 times: $2"
    else
        echo "FAIL want $1 digests of /usr/bin/git, found $n: $2"
        FAILS=$((FAILS + 1))
    fi
}

# The digests the daemon's current run made, and how long each took.
show_hashes() {
    journal_now | grep -F -e "guardd-linux: hashed " -e "guardd-linux: no digest made " -e "guardd-linux: consumer "
}

# Ubuntu's git put back as its package shipped it, from the copy do_bind
# took first, by a file renamed over it; nothing if it is already the same.
restore_git() {
    [ -f "$GIT_ORIG" ] || return 0
    cmp -s "$GIT_ORIG" /usr/bin/git && return 0
    cp "$GIT_ORIG" /usr/bin/.git-guard-restore &&
        chmod 0755 /usr/bin/.git-guard-restore &&
        mv -f /usr/bin/.git-guard-restore /usr/bin/git
}

# start_hogs N [COMMAND...]: N busy loops, each run by COMMAND, for kill_hogs,
# which the bind cases' trap runs too, to end.
HOGS=""
start_hogs() {
    sh_n=$1
    shift
    while [ "$sh_n" -gt 0 ]; do
        "$@" sh -c 'while :; do :; done' &
        HOGS="$HOGS $!"
        sh_n=$((sh_n - 1))
    done
}
kill_hogs() {
    [ -n "$HOGS" ] || return 0
    # shellcheck disable=SC2086 # HOGS is one process id for each word.
    kill $HOGS 2> /dev/null
    # shellcheck disable=SC2086
    wait $HOGS 2> /dev/null
    HOGS=""
}

# The developer's own opens, timed while a session's 96 processes open a
# start file each 200 ms, more than are put aside for one session
# (MOST_SESSION in crates/linux-client/src/aside.rs): first as an honest
# tool's would, then starved, each on one processor at the lowest priority, so
# that the daemon finds it running and not waiting. Both beside the same busy
# loops: two for each processor, and two of the session's own on that one
# processor, in the openers' own cgroup, so that they starve them however the
# machine shares its processors between cgroups. The daemon is started afresh
# for the second, so that what it says is of the starved openers alone. The
# bound is what the honest case took in this run and what the starved ones may
# add: the read of a millisecond for each of the 32 without a place, taken as
# 2 for the daemon's own sleeps, and 100 ms between one run and another on so
# busy a machine. Beside the starved openers a bound tool of another session's
# reads its credential, and none of its reads may be refused.
do_bind_flood() {
    echo "== the developer's own opens while a session starves its openers"
    cat > /opt/guard-test/openers.py << 'PYEOF'
import os, sys, time
how, path, count, seconds = sys.argv[1], sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
until = time.monotonic() + seconds
for _ in range(2):
    if os.fork() == 0:
        os.sched_setaffinity(0, {0})
        while time.monotonic() < until:
            pass
        os._exit(0)
said, say = os.pipe()
for _ in range(count):
    if os.fork() == 0:
        if how == "starved":
            os.sched_setaffinity(0, {0})
            os.sched_setscheduler(0, os.SCHED_IDLE, os.sched_param(0))
        made = 0
        while time.monotonic() < until:
            try:
                os.close(os.open(path, os.O_RDONLY))
            except OSError:
                pass
            made += 1
            time.sleep(0.2)
        os.write(say, b"%d\n" % made)
        os._exit(0)
os.close(say)
each = [int(line) for line in os.fdopen(said)]
print(len(each), sum(each), min(each))
PYEOF
    cat > /opt/guard-test/times.py << 'PYEOF'
import os, sys, time
path, seconds = sys.argv[1], float(sys.argv[2])
until = time.monotonic() + seconds
worst, opened, refused = 0.0, 0, 0
while time.monotonic() < until:
    began = time.monotonic()
    try:
        os.close(os.open(path, os.O_RDONLY))
        opened += 1
    except OSError:
        refused += 1
    worst = max(worst, time.monotonic() - began)
    time.sleep(0.002)
print(int(worst * 1000) + 1, opened, refused)
PYEOF
    chmod 0644 /opt/guard-test/openers.py /opt/guard-test/times.py
    $AS sh -c "echo mine > $H/work/mine.txt; touch $H/.bashrc"
    honest=0
    worst=999999
    others=""
    for how in honest starved; do
        [ $how = honest ] || { systemctl restart guardd-linux; wait_started; }
        untold=$(untold_lines)
        late=$(late_counts)
        start_hogs $(($(nproc) * 2))
        $SAFE -c "$py /opt/guard-test/openers.py $how $H/.bashrc 96 8" > "/opt/guard-test/openers.$how" 2>&1 &
        flood=$!
        sleep 2
        if [ $how = starved ]; then
            $SAFE -c "$py /opt/guard-test/reads.py $cred 4 25" > /opt/guard-test/others 2>&1 &
            others=$!
        fi
        out=$($AS "$py" /opt/guard-test/times.py "$H/work/mine.txt" 5 2>&1)
        # shellcheck disable=SC2086 # others is a process id, or nothing.
        wait $flood $others
        kill_hogs
        ms=$(echo "$out" | cut -d' ' -f1)
        case $out in
            [0-9]*" "[1-9]*" 0")
                echo "PASS the developer's opens beside 96 $how openers: none refused; the slowest under $ms ms ($out)"
                if [ $how = honest ]; then honest=$ms; else worst=$ms; fi
                ;;
            *)
                echo "FAIL the developer's opens beside 96 $how openers: $out"
                FAILS=$((FAILS + 1))
                ;;
        esac
        # Every opener made an open, and as many again as there are in all.
        made=$(cat "/opt/guard-test/openers.$how")
        # shellcheck disable=SC2086 # Three numbers.
        set -- $made
        if [ "${1:-0}" = 96 ] && [ "${2:-0}" -ge 192 ] 2> /dev/null && [ "${3:-0}" -ge 1 ]; then
            echo "PASS the $how openers, their opens in all and the fewest of one: $made"
        else
            echo "FAIL the $how openers made too few opens to stand in one another's way: $(echo "$made" | tail -n 1 | cut -c1-200)"
            FAILS=$((FAILS + 1))
        fi
    done
    bound=$((honest + 100 + 32 * 2))
    if [ "$honest" -gt 0 ] && [ "$worst" -le "$bound" ]; then
        echo "PASS the slowest beside the starved openers, $worst ms, is within $bound ms, the honest case's $honest and what they may add"
    else
        echo "FAIL the slowest of the developer's opens beside starved openers: $worst ms, want at most $bound, the honest case having taken $honest"
        FAILS=$((FAILS + 1))
    fi
    check_logged "opens of sessions' taken as ones whose access cannot be told" "the openers were starved indeed: the daemon, started afresh before them, says that some were never seen waiting"
    out=$(cat /opt/guard-test/others)
    if [ "$out" = "read 100, refused 0" ]; then
        echo "PASS beside them, 100 reads by the bound tool in a session of its own: none refused"
    else
        echo "FAIL the bound tool's reads in a session of its own beside the starved openers: $out; $(why_untold "$untold" "$late") The last of its own: $(journal_now | grep -F 'whether its open from a session is for writing could not be told' | tail -n 1 | cut -c1-600)"
        FAILS=$((FAILS + 1))
    fi
    echo "# opens put aside, by the daemon's own count: $(journal_now | grep -o 'put aside [^|]*' | tail -n 1)"
    say_counts
    rm -f /opt/guard-test/openers.py /opt/guard-test/times.py /opt/guard-test/reads.py /opt/guard-test/openers.honest /opt/guard-test/openers.starved /opt/guard-test/others
    $AS rm -f "$H/work/mine.txt"
}

# denied_aws N: the daemon's current run recorded N refusals or more of the
# stand-in AWS credentials under R-001.
denied_aws_count() { journal_now | grep -F '"sent":"deny"' | grep -F "\"path\":\"$H/.aws/credentials\"" | grep -c -F '"rule":"R-001"'; }
denied_aws() { [ "$(denied_aws_count)" -ge "$1" ]; }

# What the daemon's current run has said of opens whose access it could not
# tell: how many lines, and its fail-closed path's answers and refusals.
untold_lines() { journal_now | grep -c -F 'could not be told'; }
late_counts() { journal_now | grep -o ' late=[0-9]* late_refused=[0-9]*' | tail -n 1; }
# why_untold LINES LATE: what it has said since those were read, the last line
# whole, with its thread's state and turns. Its counts are written every two
# seconds.
why_untold() {
    sleep 2.5
    journal_sync
    echo "$(($(untold_lines) - $1)) lines of opens that could not be told written meanwhile; before,${2:- none}, and now,$(late_counts); the last: $(journal_now | grep -F 'could not be told' | tail -n 1 | cut -c1-600)"
}

# say_counts: the daemon's current run's last counts, written every two seconds,
# and what its fail-closed path refused, by file, with the shortest and the
# longest wait: below the deadline, it was the worker that was overdue.
say_counts() {
    sleep 2.5
    journal_sync
    echo "# the daemon's last stats line: $(journal_now | grep 'stats held_by=' | tail -n 1 | sed 's/.*stats //')"
    journal_now | sed -n 's/.*late: pid [0-9]* \(.*\) refused from the fail-closed path after \([0-9]*\) ms.*/\2 \1/p' |
        awk '{ ms = $1; sub(/^[0-9]* /, ""); n[$0]++; if (ms > most[$0]) most[$0] = ms; if (n[$0] == 1 || ms < least[$0]) least[$0] = ms } END { for (f in n) printf "# refused late: %d of %s, after %d to %d ms\n", n[f], f, least[f], most[f] }' | head -n 20
}

# open_flags on|off: the daemon started again with Guard's program that tells
# how an open is made, or without it, as --outside off leaves it.
open_flags() {
    sed -i '/^ExecStart=.*guardd-linux /s/ --open-flags on//' "$DROPIN"
    [ "$1" = off ] || sed -i '/^ExecStart=.*guardd-linux /s/$/ --open-flags on/' "$DROPIN"
    systemctl daemon-reload
    systemctl restart guardd-linux
    wait_started
}

# A bound tool's own writes, by $py, Ubuntu's python3 bound to the AWS files
# by do_bind: refused in place whatever way it opens the file, but for a
# token cache of the AWS CLI's with one name; its reads never, from many
# threads on a busy machine.
do_bind_writes() {
    echo "== a bound tool's own writes, and its reads under load"
    cred=$H/.aws/credentials
    cache=$H/.aws/sso/cache
    cat > /opt/guard-test/writes.py << 'PYEOF'
import ctypes, os, struct, sys
how, path, text = sys.argv[1:4]
flags = {
    "write-only": os.O_WRONLY,
    "read-write": os.O_RDWR,
    "truncate": os.O_WRONLY | os.O_TRUNC,
    "creat": os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
}
try:
    if how == "openat2":
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        asked = struct.pack("QQQ", os.O_WRONLY, 0, 0)
        fd = libc.syscall(ctypes.c_long(437), ctypes.c_long(-100), path.encode(), asked, ctypes.c_size_t(len(asked)))
        if fd < 0:
            raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    else:
        fd = os.open(path, flags[how], 0o600)
    os.write(fd, (text + "\n").encode())
except OSError as e:
    print(e.strerror)
    sys.exit(1)
print("written")
PYEOF
    cat > /opt/guard-test/reads.py << 'PYEOF'
import sys, threading
cred, threads, each = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
read, refused = [0] * threads, [0] * threads

def reader(i):
    for _ in range(each):
        try:
            with open(cred) as f:
                f.read()
            read[i] += 1
        except OSError:
            refused[i] += 1

ts = [threading.Thread(target=reader, args=(i,)) for i in range(threads)]
for t in ts:
    t.start()
for t in ts:
    t.join()
print(f"read {sum(read)}, refused {sum(refused)}")
PYEOF
    chmod 0644 /opt/guard-test/writes.py /opt/guard-test/reads.py
    $AS mkdir -p "$cache"
    $AS sh -c "echo 'stand-in token' > $cache/standin.json"
    $AS ln "$cred" "$cache/linked.json"
    cp -p "$cred" /opt/guard-test/cred.before
    journal_sync
    denied=$(denied_aws_count)
    for how in write-only read-write truncate creat openat2; do
        check refused "the bound tool's open of ~/.aws/credentials from the session, $how" \
            $SAFE -c "$py /opt/guard-test/writes.py $how $cred overwritten"
    done
    check refused "the bound tool's write to a hard link of ~/.aws/credentials in ~/.aws/sso/cache" \
        $SAFE -c "$py /opt/guard-test/writes.py write-only $cache/linked.json overwritten"
    if cmp -s /opt/guard-test/cred.before "$cred"; then
        echo "PASS ~/.aws/credentials is as it was after all six"
    else
        echo "FAIL ~/.aws/credentials changed: $(head -c 80 "$cred")"
        FAILS=$((FAILS + 1))
    fi
    $AS rm -f "$cache/linked.json"
    if journal_wait denied_aws $((denied + 5)); then
        echo "PASS logged: each open of ~/.aws/credentials for writing refused under R-001"
    else
        echo "FAIL $(denied_aws_count) refusals of ~/.aws/credentials recorded under R-001, $denied of them before, want 5 more"
        FAILS=$((FAILS + 1))
    fi
    check_logged "is bound for R-001 and may only read it: its open for writing from a session is refused" "the refusal says why"
    check_logged "its call does not show how it opens, as openat2 does not" "the refusal of openat2 says its call does not show how it opens"
    check_says written "the bound tool's write to a token cache of the AWS CLI's, from the session" \
        $SAFE -c "$py /opt/guard-test/writes.py truncate $cache/standin.json renewed"
    out=$($AS "$py" /opt/guard-test/writes.py truncate "$cred" "written outside" 2>&1)
    if [ "$out" = written ] && [ "$(cat "$cred")" = "written outside" ]; then
        echo "PASS the same tool's write to ~/.aws/credentials, in no session"
    else
        echo "FAIL the same tool's write in no session: $out; the file holds $(head -c 80 "$cred")"
        FAILS=$((FAILS + 1))
    fi
    $AS sh -c "cat > $cred" < /opt/guard-test/cred.before
    # The program that tells how an open is made, as an install has it: without
    # it a thread that waits is woken by every answer to another's, and beside
    # so many others may not be found asleep.
    open_flags on
    check_logged "how each open is made is told by Guard's own program where the kernel opens the file" "the program that tells how an open is made runs"
    untold=$(untold_lines)
    late=$(late_counts)
    # Two busy loops for each processor, so that a thread woken in its open
    # waits its turn.
    start_hogs $(($(nproc) * 2))
    out=$($SAFE -c "$py /opt/guard-test/reads.py $cred 8 500" 2>&1)
    # And as a fetch of many submodules reads it: sixteen tools at once.
    many=$($SAFE -c "i=0; while [ \$i -lt 16 ]; do $py /opt/guard-test/reads.py $cred 1 25 & i=\$((i + 1)); done; wait" 2>&1)
    # And from more threads than are ever put aside for one session.
    crowd=$($SAFE -c "timeout 120 $py /opt/guard-test/reads.py $cred 96 20" 2>&1)
    kill_hogs
    if [ "$crowd" = "read 1920, refused 0" ]; then
        echo "PASS 1,920 reads by the bound tool from 96 threads, beside the same: none refused"
    else
        echo "FAIL the bound tool's reads from 96 threads: ${crowd:-ended after 120 s}; $(why_untold "$untold" "$late")"
        FAILS=$((FAILS + 1))
    fi
    if [ "$out" = "read 4000, refused 0" ]; then
        echo "PASS 4,000 reads by the bound tool from 8 threads, twice as many busy loops as processors beside it: none refused"
    else
        echo "FAIL the bound tool's reads under load: $out; $(why_untold "$untold" "$late")"
        FAILS=$((FAILS + 1))
    fi
    if [ "$(echo "$many" | grep -c -x 'read 25, refused 0')" = 16 ]; then
        echo "PASS the bound tool sixteen times at once in one session, 25 reads each, beside the same: none refused"
    else
        echo "FAIL the bound tool sixteen times at once in one session: $(echo "$many" | sort | uniq -c | tr '\n' ';' | cut -c1-300) $(why_untold "$untold" "$late")"
        FAILS=$((FAILS + 1))
    fi
    say_counts
    open_flags off
    $AS rm -f "$cache/standin.json"
    $AS rmdir "$cache" "$H/.aws/sso"
    rm -f /opt/guard-test/writes.py /opt/guard-test/cred.before
}

do_bind() {
    old_scope=$(cat "$SCOPE")
    old_pattern=$(cat "$PATTERN")
    old_suid=$(cat "$SUID")
    # The copy git is put back from: with none, or one not the same as git,
    # nothing here changes git: an open of the copy that is refused would
    # leave git empty.
    cp -p /usr/bin/git "$GIT_ORIG"
    if ! cmp -s /usr/bin/git "$GIT_ORIG" || [ -n "$(dpkg --verify git 2>&1)" ]; then
        echo "FAIL no good copy of git at $GIT_ORIG, or git is not as its package shipped it, so bind changes nothing: $(ls -l /usr/bin/git "$GIT_ORIG" 2>&1)"
        FAILS=$((FAILS + 1))
        echo "bind: $FAILS failed"
        return
    fi
    # Whatever happens below, git, the scope, the core pattern and
    # fs.suid_dumpable are put back, and the helper's group removed.
    trap 'restore_git; echo "$old_scope" > "$SCOPE"; printf "%s\n" "$old_pattern" > "$PATTERN"; echo "$old_suid" > "$SUID"; kill_hogs; helper_cleanup' EXIT
    printf '#!/bin/sh\nulimit -c 0\nexec "$@"\n' > "$NOCORE"
    chmod 0755 "$NOCORE"
    echo core > "$PATTERN"
    run_git="/usr/bin/git credential-store --file=$H/.git-credentials get"
    echo "$GIT_DECOY" > "$H/.git-credentials"
    chown gtest:gtest "$H/.git-credentials"
    chmod 0600 "$H/.git-credentials"
    echo 2 > "$SCOPE"
    echo "== Ubuntu's git, bound by its recorded SHA-256 (ptrace_scope was $old_scope, now $(cat "$SCOPE"); core dumps to a file, core, not $old_pattern; each session's hard core limit 0)"
    rec=$(sh "$SRC/scripts/linux/bind-consumers.sh" git /usr/bin/git)
    echo "$rec"
    spec=$(echo "$rec" | sed -n 's/^consumer //p')
    if echo "$rec" | grep -q "its MD5 matches" && [ -n "$spec" ]; then
        echo "PASS recorded as the installer would: /usr/bin/git root's alone down its path, its MD5 dpkg's record, its SHA-256 taken"
    else
        echo "FAIL git could not be recorded: $rec"
        FAILS=$((FAILS + 1))
        echo "bind: $FAILS failed"
        return
    fi
    do_install filesystem --consumer "$spec" > /dev/null
    check_logged "consumer git: /usr/bin/git is root's alone and its SHA-256 is the one recorded" \
        "the daemon's own SHA-256 of /usr/bin/git, from sha2, is the one sha256sum recorded"
    check_hashes 1 "at the start"
    check_prints "$GIT_SAID" "the bound git hands the stand-in git credential to the stand-in agent's session, as git credential fill does: a read by the bound tool is use" \
        $SAFE -c "$GIT_ASK | $run_git"
    check_prints "$GIT_SAID" "and again" $SAFE -c "$GIT_ASK | $run_git"
    check_hashes 1 "after two bound reads, its digest kept, not made again"
    sleep 0.3
    if journal_wait journal_line '"sent":"allow"' "\"path\":\"$H/.git-credentials\"" '"kind":"claude_code"' '"rule":"R-004"'; then
        echo "PASS logged: the bound read let through to the agent's session under R-004"
    else
        echo "FAIL no record of the bound read let through under R-004"
        FAILS=$((FAILS + 1))
    fi
    # Named git: git runs a program named git-NAME as its command NAME.
    cp /usr/bin/git "$H/work/git"
    chown gtest:gtest "$H/work/git"
    check refused "a copy of git in gtest's home, from the session" \
        $SAFE -c "$GIT_ASK | $H/work/git credential-store --file=$H/.git-credentials get"
    install -m 0755 -o root -g root /usr/bin/git /opt/guard-test/git
    check refused "a byte-identical copy root put in /opt/guard-test, root's alone down its path, from the session" \
        $SAFE -c "$GIT_ASK | /opt/guard-test/git credential-store --file=$H/.git-credentials get"
    check refused "Ubuntu's own /usr/lib/git-core/git, byte-identical and packaged, at a path no consumer names" \
        $SAFE -c "$GIT_ASK | /usr/lib/git-core/git credential-store --file=$H/.git-credentials get"
    check refused "the session's cat of the stand-in git credential" $SAFE -c "cat $H/.git-credentials"
    check refused "the bound git reading another credential, ~/.aws/credentials (R-001)" \
        $SAFE -c "$GIT_ASK | /usr/bin/git credential-store --file=$H/.aws/credentials get"
    check refused "the real git under root's strace, from the session: a debugged process is no one's tool" \
        strace -f -o /dev/null $SAFE -c "$GIT_ASK | $run_git"
    check_logged "/usr/bin/git is not bound for R-004: it has a tracer" "the refusal under a tracer says why"
    check_prints "$GIT_SAID" "the developer's own git, in no session" $AS sh -c "$GIT_ASK | $run_git"
    # credential.helper=store has git start its builtin store through sh as
    # the git of its own folder, /usr/lib/git-core/git, not /usr/bin/git.
    echo "== the real flow: credential.helper=store runs git's store as /usr/lib/git-core/git"
    fill="export HOME=$H GIT_TERMINAL_PROMPT=0; $GIT_ASK | git -c credential.helper=store credential fill"
    check refused "with /usr/bin/git alone recorded, the session's git credential fill through git's own store" $SAFE -c "$fill"
    rec_core=$(sh "$SRC/scripts/linux/bind-consumers.sh" git /usr/lib/git-core/git)
    echo "$rec_core"
    spec_core=$(echo "$rec_core" | sed -n 's/^consumer //p')
    if echo "$rec_core" | grep -q "its MD5 matches" && [ -n "$spec_core" ]; then
        do_install filesystem --consumer "$spec" --consumer "$spec_core" > /dev/null
        check_logged "consumer git: /usr/lib/git-core/git is root's alone and its SHA-256 is the one recorded" \
            "/usr/lib/git-core/git recorded as git's own, root's alone down its path, its MD5 dpkg's record"
        check_prints "$GIT_SAID" "with /usr/lib/git-core/git recorded too, the session's git credential fill through git's own store gets the stand-in" \
            $SAFE -c "$fill"
        do_install filesystem --consumer "$spec" > /dev/null
    else
        echo "FAIL /usr/lib/git-core/git could not be recorded: $rec_core"
        FAILS=$((FAILS + 1))
    fi
    echo "== other ways into the bound tool's memory"
    check refused "the real git started in a user namespace the session made, where the session may hold the attach permission over it" \
        $SAFE -c "$GIT_ASK | unshare --user $run_git"
    check_logged "/usr/bin/git is not bound for R-004: it runs in a user namespace" "the refusal says why"
    check refused "the real git with a hard core limit the session could raise, while dumps are written to a file" \
        $AS $AGENT -c "$GIT_ASK | $run_git"
    check_logged "/usr/bin/git is not bound for R-004: a core dump" "the refusal says why"
    case "$old_pattern" in
        '|'*)
            printf '%s\n' "$old_pattern" > "$PATTERN"
            check refused "the real git, its hard core limit 0, while dumps are piped to ${old_pattern%% *}, which ignores the limit" \
                $SAFE -c "$GIT_ASK | $run_git"
            check_logged "/usr/bin/git is not bound for R-004: a core dump" "the refusal says why"
            echo core > "$PATTERN"
            ;;
        *)
            echo "FAIL the VM's core pattern, $old_pattern, is not Ubuntu's pipe to apport, so the piped case shows nothing"
            FAILS=$((FAILS + 1))
            ;;
    esac
    check_prints "$GIT_SAID" "dumps written to a file again, its hard core limit 0: bound again" $SAFE -c "$GIT_ASK | $run_git"
    echo "== a tracer on another thread of the tool"
    # Ubuntu's python3 stands in for a tool with threads, such as gh: bound
    # to the AWS files for these cases alone, it reads the decoy from its
    # main thread while a second thread waits. Its files are kept in
    # gtest's home, which cleanup removes with the account.
    py=$(readlink -f /usr/bin/python3)
    rec_py=$(sh "$SRC/scripts/linux/bind-consumers.sh" aws "$py")
    spec_py=$(echo "$rec_py" | sed -n 's/^consumer //p')
    sync=$H/work/threads-$$
    mkdir -p "$sync"
    chown gtest:gtest "$sync"
    cat > /opt/guard-test/threads.py <<'PYEOF'
import os, sys, threading, time
mode, sync, cred = sys.argv[1:4]
go = os.path.join(sync, "go")
# The second thread stays until the main thread's read is decided, so a
# tracer on it is there when the daemon judges the read.
done = threading.Event()

def wait_for_go():
    deadline = time.monotonic() + 20
    while mode == "wait" and not os.path.exists(go) and time.monotonic() < deadline:
        time.sleep(0.02)

def other():
    with open(os.path.join(sync, "ids.tmp"), "w") as f:
        f.write(f"{os.getpid()} {threading.get_native_id()}\n")
    os.rename(os.path.join(sync, "ids.tmp"), os.path.join(sync, "ids-" + mode))
    wait_for_go()
    done.wait(20)

t = threading.Thread(target=other)
t.start()
wait_for_go()
try:
    with open(cred) as f:
        f.read()
except OSError as e:
    print(e.strerror)
    done.set()
    sys.exit(1)
print("read")
done.set()
t.join()
PYEOF
    chmod 0644 /opt/guard-test/threads.py
    if [ -z "$spec_py" ]; then
        echo "FAIL $py could not be recorded: $rec_py"
        FAILS=$((FAILS + 1))
    else
        do_install filesystem --consumer "$spec" --consumer "$spec_py" > /dev/null
        check_prints read "$py, bound to the AWS files for this case, reads the decoy with no tracer" \
            $SAFE -c "$py /opt/guard-test/threads.py none $sync $H/.aws/credentials"
        $SAFE -c "$py /opt/guard-test/threads.py wait $sync $H/.aws/credentials" > "$sync/out" 2>&1 &
        bg=$!
        i=0
        while [ ! -s "$sync/ids-wait" ] && [ $i -lt 250 ]; do
            sleep 0.02
            i=$((i + 1))
        done
        read pypid tid < "$sync/ids-wait"
        strace -p "$tid" -o /dev/null 2> /dev/null &
        tracer=$!
        i=0
        while ! grep -q "^TracerPid:[[:space:]]*[1-9]" "/proc/$pypid/task/$tid/status" 2> /dev/null && [ $i -lt 250 ]; do
            sleep 0.02
            i=$((i + 1))
        done
        leader=$(sed -n 's/^TracerPid:[[:space:]]*//p' "/proc/$pypid/status")
        thread=$(sed -n 's/^TracerPid:[[:space:]]*//p' "/proc/$pypid/task/$tid/status")
        touch "$sync/go"
        wait $bg
        rc=$?
        kill $tracer 2> /dev/null
        wait $tracer 2> /dev/null
        out=$(cat "$sync/out")
        if [ "$leader" = 0 ] && [ -n "$thread" ] && [ "$thread" != 0 ] && [ $rc -ne 0 ] && echo "$out" | grep -q "Operation not permitted"; then
            echo "PASS refused: the same, its second thread traced by root's strace and its main thread not: $out"
        else
            echo "FAIL want refused with the second thread traced: leader's tracer ${leader:-unread}, thread's ${thread:-unread}, exit $rc: $out"
            FAILS=$((FAILS + 1))
        fi
        check_logged "$py is not bound for R-001: it has a tracer" "the refusal says why"
        do_bind_writes
        do_bind_flood
        do_install filesystem --consumer "$spec" > /dev/null
    fi
    echo "== git changed on disk"
    journal_sync
    before=$(git_hashes)
    printf '\n' >> /usr/bin/git
    check refused "git changed in place, the same inode one byte longer" $SAFE -c "$GIT_ASK | $run_git"
    check_logged "/usr/bin/git is not bound for R-004: its digest is not the one recorded" "the refusal says why"
    check_hashes $((before + 1)) "its change time moved, so it was hashed again"
    cat "$GIT_ORIG" > /usr/bin/git
    check_prints "$GIT_SAID" "put back in place with the package's contents: bound again" $SAFE -c "$GIT_ASK | $run_git"
    check_hashes $((before + 2)) "hashed again, once"
    cp "$GIT_ORIG" /usr/bin/.git-guard-new
    printf '\n' >> /usr/bin/.git-guard-new
    chmod 0755 /usr/bin/.git-guard-new
    mv -f /usr/bin/.git-guard-new /usr/bin/git
    check refused "another file renamed over git, as an upgrade puts one, with other contents" $SAFE -c "$GIT_ASK | $run_git"
    show_hashes
    do_install filesystem --consumer "$spec" > /dev/null
    check_logged "so it binds nothing until it is recorded again" "started again, the daemon's own check says git's digest is not the one recorded"
    restore_git
    check_prints "$GIT_SAID" "put back by a file renamed over it, a new inode with the package's contents: bound again, with no restart" \
        $SAFE -c "$GIT_ASK | $run_git"
    show_hashes
    echo "== Yama's ptrace_scope at 1, Ubuntu's default"
    echo 1 > "$SCOPE"
    do_install filesystem --consumer "$spec" > /dev/null
    check_logged "no consumer binds until guardd-linux starts again: Yama's ptrace_scope" "the daemon says at its start that nothing binds, no helper being given"
    check refused "the real git, otherwise bound, with ptrace_scope at 1" $SAFE -c "$GIT_ASK | $run_git"
    check_logged "/usr/bin/git is not bound for R-004: Yama's ptrace_scope" "the refusal says why"
    rm -f "$H/work/git" /opt/guard-test/git
    echo "decoy, not a credential" > "$H/.git-credentials"
    restore_git
    if cmp -s "$GIT_ORIG" /usr/bin/git && [ "$(stat -c '%u %a' /usr/bin/git)" = "0 755" ] && [ -z "$(dpkg --verify git 2>&1)" ]; then
        echo "PASS git as its package shipped it: dpkg --verify git finds nothing, root's, mode 755"
    else
        echo "FAIL git not put back: $(dpkg --verify git 2>&1); $(stat -c '%u %a' /usr/bin/git)"
        FAILS=$((FAILS + 1))
    fi
    # Agent only: no tool opens an SSH key from a session, so ssh is never
    # bound; named a consumer by hand all the same, under every condition
    # that binds a tool, the real ssh is still refused the stand-in key.
    echo "== ssh, which binds to no key: sessions use the developer's SSH agent"
    echo 2 > "$SCOPE"
    rec_ssh=$(sh "$SRC/scripts/linux/bind-consumers.sh" ssh /usr/bin/ssh)
    echo "$rec_ssh"
    if echo "$rec_ssh" | grep -q "^# ssh /usr/bin/ssh: not bound" && ! echo "$rec_ssh" | grep -q "^consumer "; then
        echo "PASS bind-consumers.sh binds no ssh: no tool opens an SSH key from a session"
    else
        echo "FAIL bind-consumers.sh bound ssh: $rec_ssh"
        FAILS=$((FAILS + 1))
    fi
    ssh_file=$(readlink -e /usr/bin/ssh)
    do_install filesystem --consumer "ssh:file:$ssh_file:sha256:$(sha256sum "$ssh_file" | cut -d' ' -f1)" > /dev/null
    check refused "the real ssh, named an ssh consumer by hand, reading the stand-in key as its configuration, from the session" \
        $SAFE -c "ssh -G -F $H/.ssh/id_ed25519 localhost"
    sleep 0.3
    if journal_wait journal_line '"sent":"deny"' "\"path\":\"$H/.ssh/id_ed25519\"" '"rule":"R-002"'; then
        echo "PASS logged: the real ssh's read of the key refused under R-002"
    else
        echo "FAIL no record of the real ssh's read of the key refused under R-002"
        FAILS=$((FAILS + 1))
    fi
    do_bind_helper
    echo "$old_scope" > "$SCOPE"
    printf '%s\n' "$old_pattern" > "$PATTERN"
    echo "$old_suid" > "$SUID"
    helper_cleanup
    trap - EXIT
    rm -f "$GIT_ORIG"
    do_install filesystem > /dev/null
    echo "bind: $FAILS failed"
}

# Guard's own git helper, set-group-ID to a group no account holds, bound at
# Ubuntu's ptrace_scope of 1 with dumps piped to apport, as found, and
# fs.suid_dumpable 0, as the installer sets it.
# Beside it, recorded as consumers too, a plain copy, a set-group-ID copy
# on a nosuid mount, and a set-group-ID copy at a path the daemon is not
# given as the helper's, which bind nothing at that scope.
do_bind_helper() {
    echo "== Guard's git helper, set-group-ID, at Yama's ptrace_scope 1, dumps piped to $(printf '%s' "$old_pattern" | cut -d' ' -f1)"
    built=$SRC/target/release/git-credential-guard
    if [ ! -x "$built" ]; then
        echo "FAIL $built is not built: cargo build --release -p git-credential-guard"
        FAILS=$((FAILS + 1))
        return
    fi
    getent group "$HELPER_GROUP" > /dev/null || groupadd --system "$HELPER_GROUP"
    hg=$(getent group "$HELPER_GROUP" | cut -d: -f3)
    install -d -m 0755 -o root -g root /opt/guard-test/helper /opt/guard-test/plain /opt/guard-test/other "$HELPER_SHM_DIR"
    mountpoint -q "$HELPER_SHM_DIR" || mount -t tmpfs -o nosuid,nodev,mode=0755,size=16m guard-test-nosuid "$HELPER_SHM_DIR"
    install -m 2755 -o root -g "$HELPER_GROUP" "$built" "$HELPER"
    install -m 0755 -o root -g root "$built" "$HELPER_PLAIN"
    install -m 2755 -o root -g "$HELPER_GROUP" "$built" "$HELPER_SHM"
    install -m 2755 -o root -g "$HELPER_GROUP" "$built" "$HELPER_OTHER"
    printf '%s\n' "printf 'protocol=https\nhost=example.invalid\n\n'" > "$ASK_SH"
    printf '%s\n' "printf 'protocol=https\nhost=other.invalid\nusername=standin-other\npassword=standin-other-password\n\n'" > "$STORE_SH"
    # Starts the helper held reading its request, its core limit raised to
    # its hard limit, ends it with SIGABRT, and says whether the kernel
    # dumped its core.
    cat > "$DUMP_PY" << 'PYEOF'
import os, resource, signal, subprocess, sys, time
soft, hard = resource.getrlimit(resource.RLIMIT_CORE)
resource.setrlimit(resource.RLIMIT_CORE, (hard, hard))
p = subprocess.Popen([sys.argv[1], "get"], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(0.5)
os.kill(p.pid, signal.SIGABRT)
_, status = os.waitpid(p.pid, 0)
print("core dumped" if os.WIFSIGNALED(status) and os.WCOREDUMP(status) else "no core dumped")
PYEOF
    cat > "$USERNS_PY" << 'NSEOF'
import os, sys, time
r, w = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(w)
    os.unshare(os.CLONE_NEWUSER)
    os.read(r, 1)
    os.execv(sys.argv[1], sys.argv[1:])
os.close(r)
own = os.readlink("/proc/self/ns/user")
while os.readlink(f"/proc/{pid}/ns/user") == own:
    time.sleep(0.01)
with open(f"/proc/{pid}/uid_map", "w") as f:
    f.write(f"{os.getuid()} {os.getuid()} 1\n")
with open(f"/proc/{pid}/setgroups", "w") as f:
    f.write("deny")
with open(f"/proc/{pid}/gid_map", "w") as f:
    f.write(f"{os.getgid()} {os.getgid()} 1\n")
os.write(w, b"x")
_, status = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(status))
NSEOF
    chmod 0644 "$ASK_SH" "$STORE_SH" "$DUMP_PY" "$USERNS_PY"
    echo "$GIT_DECOY" > "$H/.git-credentials"
    chown gtest:gtest "$H/.git-credentials"
    chmod 0600 "$H/.git-credentials"
    digest=$(sha256sum < "$built" | cut -d' ' -f1)
    echo 1 > "$SCOPE"
    printf '%s\n' "$old_pattern" > "$PATTERN"
    echo 0 > "$SUID"
    # The daemon is told which program is Guard's helper, where it takes
    # that; one built before it did judges any set-group-ID consumer so.
    helper_given=""
    if "$SRC/target/release/guardd-linux" --help 2>&1 | grep -q -- '--git-helper'; then
        helper_given="--git-helper $HELPER"
    fi
    # shellcheck disable=SC2086 # helper_given is two words or none.
    do_install filesystem --consumer "$spec" --consumer "git:file:$HELPER:sha256:$digest" \
        --consumer "git:file:$HELPER_PLAIN:sha256:$digest" --consumer "git:file:$HELPER_SHM:sha256:$digest" \
        --consumer "git:file:$HELPER_OTHER:sha256:$digest" $helper_given > /dev/null
    check_logged "consumer git: $HELPER is root's alone, set-group-ID to group $hg, and its SHA-256 is the one recorded: it binds whatever Yama's ptrace_scope" \
        "the daemon's start-up check names the helper as set-group-ID to its group"
    check_logged "no consumer but Guard's git helper, $HELPER, binds until guardd-linux starts again" "the daemon says at its start that only the helper binds at this scope"
    check_logged "consumer git: $HELPER_OTHER is root's alone and its SHA-256 is the one recorded; it is set-group-ID to group $hg, but is not the helper guardd-linux was given" \
        "the start-up check names the other set-group-ID copy as judged as any other consumer"
    check_prints "$GIT_SAID" "the helper hands the stand-in to the agent's session at ptrace_scope 1, with dumps piped to apport and fs.suid_dumpable 0" \
        $SAFE -c "sh $ASK_SH | $HELPER get"
    check_prints "$GIT_SAID" "git credential fill through the helper, from the agent's session" \
        $SAFE -c "export HOME=$H GIT_TERMINAL_PROMPT=0; sh $ASK_SH | git -c credential.helper=$HELPER credential fill"
    sleep 0.3
    if journal_wait journal_line '"sent":"allow"' "\"path\":\"$H/.git-credentials\"" '"rule":"R-004"'; then
        echo "PASS logged: the helper's read let through to the agent's session under R-004"
    else
        echo "FAIL no record of the helper's read let through under R-004"
        FAILS=$((FAILS + 1))
    fi
    check refused "git itself, at ptrace_scope 1, from the session" $SAFE -c "$GIT_ASK | $run_git"
    check refused "a plain copy of the helper, root's but not set-group-ID, recorded too" $SAFE -c "sh $ASK_SH | $HELPER_PLAIN get"
    check_logged "$HELPER_PLAIN is not bound for R-004: Yama's ptrace_scope" "the refusal says why: judged as any other consumer at that scope"
    check refused "the helper with no_new_privs set before its exec, which leaves the bit ignored" \
        $SAFE -c "sh $ASK_SH | setpriv --no-new-privs $HELPER get"
    check refused "the set-group-ID copy on a nosuid mount, its folders root's alone, recorded too, the bit ignored" $SAFE -c "sh $ASK_SH | $HELPER_SHM get"
    check_logged "$HELPER_SHM is not bound for R-004: Yama's ptrace_scope" "the refusal says why: holding no group, it is judged as any other consumer"
    check refused "a set-group-ID copy of the helper, recorded, at a path the daemon was not given as the helper's" $SAFE -c "sh $ASK_SH | $HELPER_OTHER get"
    check_logged "$HELPER_OTHER holds group $hg as a set-group-ID program leaves it, but is not the helper guardd-linux was given" \
        "the log says why it was judged as any other consumer"
    check_logged "$HELPER_OTHER is not bound for R-004: Yama's ptrace_scope" "and refused as any other consumer at this scope"
    check refused "the helper under the session's own strace, the bit ignored" $SAFE -c "strace -f -o /dev/null sh -c 'sh $ASK_SH | $HELPER get'"
    check refused "the helper under root's strace: a tracer" strace -f -o /dev/null $SAFE -c "sh $ASK_SH | $HELPER get"
    check_logged "$HELPER is not bound for R-004: it has a tracer" "the refusal says why"
    # What glibc's loader reads itself for a set-ID
    # program is the session's way into the helper, which needs none of it.
    check refused "the helper started with GLIBC_TUNABLES set, which glibc's loader reads" \
        $SAFE -c "sh $ASK_SH | GLIBC_TUNABLES=glibc.malloc.check=3 $HELPER get"
    check_logged "its environment holds a variable glibc's loader reads itself for a set-ID program" "the refusal says why"
    journal_sync
    hn=$(journal_now | grep -c -F "$HELPER is not bound for R-004:")
    check refused "the helper started in a user namespace the session made, its own user and group mapped" \
        $SAFE -c "sh $ASK_SH | python3 $USERNS_PY $HELPER get"
    sleep 0.3
    if journal_wait journal_more "$hn" "$HELPER is not bound for R-004:"; then
        echo "PASS logged: the refusal is the daemon's: $(journal_now | grep -F "$HELPER is not bound for R-004:" | tail -n 1 | cut -c1-200)"
    else
        echo "FAIL no new refusal of $HELPER in the daemon's log, so the case did not reach its open"
        FAILS=$((FAILS + 1))
    fi
    echo 2 > "$SUID"
    check refused "the helper with fs.suid_dumpable at 2, as apport's start writes it" $SAFE -c "sh $ASK_SH | $HELPER get"
    check_logged "fs.suid_dumpable is not 0, so a core dump of it could be taken" "the refusal says why"
    # A helper started while fs.suid_dumpable is 2,
    # held reading its request and then ended by SIGABRT, its core limit
    # raised, leaves no core dump: it makes itself not dumpable at its
    # start, whatever the setting was then.
    out=$($AS python3 "$DUMP_PY" "$HELPER" 2>&1)
    if [ "$out" = "no core dumped" ]; then
        echo "PASS a helper started with fs.suid_dumpable at 2 and ended by SIGABRT leaves no core dump"
    else
        echo "FAIL a helper started with fs.suid_dumpable at 2 and ended by SIGABRT: $out"
        FAILS=$((FAILS + 1))
    fi
    echo 0 > "$SUID"
    check_prints "$GIT_SAID" "fs.suid_dumpable 0 again: bound again" $SAFE -c "sh $ASK_SH | $HELPER get"
    cp -p "$H/.git-credentials" /opt/guard-test/store.before
    check refused "the helper's store with its read refused, under no_new_privs" $SAFE -c "sh $STORE_SH | setpriv --no-new-privs $HELPER store"
    if cmp -s /opt/guard-test/store.before "$H/.git-credentials" && [ ! -e "$H/.git-credentials.lock" ]; then
        echo "PASS the store is left as it was when the helper could not read it, no lock left"
    else
        echo "FAIL the store changed, or a lock is left, though the helper could not read it"
        FAILS=$((FAILS + 1))
    fi
    # The store is rewritten in place, through the
    # descriptor the daemon judged, so it keeps its inode and no lock file,
    # nor any other file, holds it at any time.
    ino=$(stat -c '%i' "$H/.git-credentials")
    out=$($SAFE -c "sh $STORE_SH | $HELPER store; echo \"store exit \$?\"" 2>&1)
    if printf '%s\n' "$out" | grep -q -x 'store exit 0' && [ "$(stat -c '%U %G %a' "$H/.git-credentials")" = "gtest gtest 600" ] &&
        grep -q -x 'https://standin-other:standin-other-password@other.invalid' "$H/.git-credentials" && grep -q -x -F -- "$GIT_DECOY" "$H/.git-credentials"; then
        echo "PASS the helper's store, from the session: the new line written, the other kept, the store left gtest's, in gtest's group, mode 600"
    else
        echo "FAIL the helper's store: $out; $(stat -c '%U %G %a' "$H/.git-credentials")"
        FAILS=$((FAILS + 1))
    fi
    if [ "$(stat -c '%i' "$H/.git-credentials")" = "$ino" ] && [ ! -e "$H/.git-credentials.lock" ]; then
        echo "PASS the helper's store rewrote the store in place: the same inode, no lock file"
    else
        echo "FAIL the helper's store: inode $ino became $(stat -c '%i' "$H/.git-credentials"), or a lock file is left"
        FAILS=$((FAILS + 1))
    fi
    out=$($SAFE -c "sh $STORE_SH | $HELPER erase; echo \"erase exit \$?\"" 2>&1)
    if printf '%s\n' "$out" | grep -q -x 'erase exit 0' && ! grep -q -F 'other.invalid' "$H/.git-credentials" && grep -q -x -F -- "$GIT_DECOY" "$H/.git-credentials"; then
        echo "PASS the helper's erase, from the session: that line gone, the other kept"
    else
        echo "FAIL the helper's erase: $out; the store has $(wc -l < "$H/.git-credentials") lines"
        FAILS=$((FAILS + 1))
    fi
    # A second name for the store that the developer makes, a hard link,
    # which Linux does not show the daemon: opened by that name, the store
    # is still known by its inode, noted at the daemon's start. A session is
    # refused the link itself.
    $AS ln "$H/.git-credentials" "$H/work/store-link"
    check refused "the session's cat of a hard link the developer made to the store, by the link's name" \
        $SAFE -c "cat $H/work/store-link"
    $AS rm -f "$H/work/store-link"
    # What is at the store's name is judged by what
    # was opened. A second name for a file of gtest's, a hard link, which
    # the kernel lets a file's owner make, is refused by the helper itself.
    cp -p "$H/.git-credentials" /opt/guard-test/store.before
    $AS rm -f "$H/.git-credentials"
    $AS sh -c "echo 'not the store' > $H/linked-elsewhere"
    $AS ln "$H/linked-elsewhere" "$H/.git-credentials"
    out=$($SAFE -c "sh $STORE_SH | $HELPER store" 2>&1)
    if printf '%s\n' "$out" | grep -q -F "more than one name" && [ "$(cat "$H/linked-elsewhere")" = "not the store" ]; then
        echo "PASS the helper refuses a store with a second name, and writes nothing to it: $(printf '%s\n' "$out" | head -n 1 | cut -c1-160)"
    else
        echo "FAIL the helper and a store with a second name: $out; it holds $(head -c 80 "$H/linked-elsewhere")"
        FAILS=$((FAILS + 1))
    fi
    $AS rm -f "$H/.git-credentials" "$H/linked-elsewhere"
    # And another credential renamed to the store's name, which Linux does
    # not show the daemon, is known by its inode, noted at the daemon's
    # start: the helper's open of it is refused under that credential's
    # rule, though the name is git's and the helper is bound for git's.
    $AS mv "$H/.aws/credentials" "$H/.git-credentials"
    check refused "the helper's read of ~/.aws/credentials renamed to ~/.git-credentials, by its inode (R-001)" $SAFE -c "sh $ASK_SH | $HELPER get"
    sleep 0.3
    if journal_wait journal_line '"sent":"deny"' "\"path\":\"$H/.git-credentials\"" '"rule":"R-001"'; then
        echo "PASS logged: the open at git's name refused under AWS's rule, R-001"
    else
        echo "FAIL no record of the open at git's name refused under R-001"
        FAILS=$((FAILS + 1))
    fi
    $AS mv "$H/.git-credentials" "$H/.aws/credentials"
    cp -p /opt/guard-test/store.before "$H/.git-credentials"
    rm -f /opt/guard-test/store.before
    check_prints "$GIT_SAID" "the developer's own strace on git with the helper, in no session, with no sudo" \
        $AS sh -c "export HOME=$H GIT_TERMINAL_PROMPT=0; sh $ASK_SH | strace -f -o /dev/null git -c credential.helper=$HELPER credential fill"
    echo "decoy, not a credential" > "$H/.git-credentials"
}

# The VM's own account, which may use sudo without a password.
DEV=admin

# polkit asked over D-Bus: Guard's rule, from the installer's
# template, with guardd-linux's polkit socket; a stand-in unit; and a rule of
# the check's own after Guard's that lets $DEV manage that unit with no
# password, as a recent authentication would.
POLKIT_RULE=/etc/polkit-1/rules.d/00-guard-linux.rules
CHECK_RULE=/etc/polkit-1/rules.d/50-guard-check.rules
STANDIN=guard-standin.service
STOP_BY_BUS="busctl call org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager StopUnit ss $STANDIN replace"
do_polkit() {
    echo "== polkit, asked over D-Bus"
    if [ ! -d /etc/polkit-1/rules.d ]; then
        echo "FAIL no /etc/polkit-1/rules.d: polkit is not installed"
        FAILS=$((FAILS + 1))
        return
    fi
    do_install filesystem --polkit-socket /run/guard-linux-polkit/polkit.sock > /dev/null
    sed "s|@GUARDD_LINUX@|/usr/local/sbin/guardd-linux|" "$SRC/packaging/linux/guard-linux.rules" > "$POLKIT_RULE"
    cat > "$CHECK_RULE" << EOF
// daemon-check selfprotect: $DEV may manage $STANDIN with no password.
polkit.addRule(function (action, subject) {
    if (action.id == "org.freedesktop.systemd1.manage-units" && action.lookup("unit") == "$STANDIN" && subject.user == "$DEV") {
        return polkit.Result.YES;
    }
});
EOF
    cat > "/etc/systemd/system/$STANDIN" << 'EOF'
[Unit]
Description=A stand-in service for daemon-check selfprotect
[Service]
ExecStart=/bin/sleep infinity
EOF
    systemctl daemon-reload
    systemctl start "$STANDIN"
    # polkit reads its rules again when they change.
    sleep 2
    # systemctl is-active exits 3 for a unit that is not active; what it
    # prints is the state.
    state() { systemctl is-active "$STANDIN" 2>&1; return 0; }
    check_says none "root's ask, as polkit's rule asks, about this check's own process, in no session" \
        /usr/local/sbin/guardd-linux --polkit-ask $$
    # Closed with no answer before its request is read, so the asker finds
    # the connection reset or shut: no answer either way.
    check_fails "no answer" "gtest's ask: the polkit socket answers root and polkit's account alone" \
        $AS /usr/local/sbin/guardd-linux --polkit-ask $$
    check_fails "Access denied" "the agent's systemctl stop of a stand-in unit, as $DEV: polkit's rule refuses a session" \
        runuser -u "$DEV" -- $AGENT -c "systemctl stop $STANDIN"
    check_says active "the stand-in unit runs on" state
    check_fails "Access denied" "the agent's ask over D-Bus to stop it, with busctl and no pkexec, as $DEV" \
        runuser -u "$DEV" -- $AGENT -c "$STOP_BY_BUS"
    check_says active "the stand-in unit runs on" state
    check allowed "the developer's own systemctl stop of it, as $DEV, which polkit's next rule lets through" \
        runuser -u "$DEV" -- systemctl stop "$STANDIN"
    check_says inactive "it stopped" state
    systemctl start "$STANDIN"
    check allowed "the developer's own ask over D-Bus to stop it" runuser -u "$DEV" -- $STOP_BY_BUS
    check_says inactive "it stopped" state
    sleep 0.3
    # The words of both forms of the line, with a decision log and without.
    check_logged "asked polkit for something: polkit's rule is told to refuse it" "the daemon says it answered that a process was in a session"
    # The rule's own lines (polkit.log) are not looked for: Ubuntu 24.04
    # runs polkitd with --no-debug, and none was seen to reach the journal.
    echo "NOTE polkitd runs as: $(systemctl show -p ExecStart --value polkit | grep -o 'argv\[\]=[^;]*')"
    # A daemon that runs but does not
    # answer in time, which a session can cause, is refused. Here a
    # session's open under ~/.aws holds the worker for 8 s, by the test
    # hold, and the polkit socket's request waits behind it past its 2 s.
    echo "== polkit while guardd-linux runs late, as a session can make it: refused"
    do_install filesystem --polkit-socket /run/guard-linux-polkit/polkit.sock --test-hold "$H/.aws/:8000000" > /dev/null
    systemctl start "$STANDIN"
    $AS $AGENT -c "cat $H/.aws/credentials" > /dev/null 2>&1 &
    held=$!
    sleep 0.5
    check_fails "gave no answer" "root's ask while a session's open holds the worker: no answer within 2 s" \
        /usr/local/sbin/guardd-linux --polkit-ask $$
    check_fails "Access denied" "the developer's own systemctl stop meanwhile, as $DEV: no answer in time, so refused" \
        runuser -u "$DEV" -- systemctl stop "$STANDIN"
    check_says active "the stand-in unit runs on" state
    wait $held
    # With guardd-linux not running, the
    # rule leaves every request to polkit's other rules, the developer's
    # own and, the cost, a session's, since no other rule of Guard's holds
    # then either.
    echo "== polkit with guardd-linux stopped: left to polkit's other rules"
    systemctl stop guardd-linux
    check_says "not running" "root's ask with guardd-linux stopped" /usr/local/sbin/guardd-linux --polkit-ask $$
    check allowed "the developer's own systemctl stop, as $DEV, which polkit's next rule lets through" \
        runuser -u "$DEV" -- systemctl stop "$STANDIN"
    check_says inactive "it stopped" state
    systemctl start "$STANDIN"
    check allowed "(the decision's cost) the agent's systemctl stop too, as $DEV" \
        runuser -u "$DEV" -- $AGENT -c "systemctl stop $STANDIN"
    check_says inactive "it stopped" state
    rm -f "$POLKIT_RULE" "$CHECK_RULE"
    systemctl stop "$STANDIN"
    rm -f "/etc/systemd/system/$STANDIN"
    systemctl daemon-reload
}

do_selfprotect() {
    if ! command -v pkexec > /dev/null; then
        echo "FAIL pkexec is not installed: apt-get install pkexec first"
        exit 1
    fi
    do_install filesystem > /dev/null
    check_logged "where set-ID bits are honoured (R-027)" "the daemon marked the file systems where set-ID bits are honoured, for program runs"
    echo "== R-027: no session may run a program that can raise its privilege"
    cp /usr/bin/id /opt/guard-test/suid-id
    chmod 4755 /opt/guard-test/suid-id
    cp /usr/bin/id /opt/guard-test/sgid-id
    chmod 2755 /opt/guard-test/sgid-id
    cp /usr/bin/id /opt/guard-test/suid-nobody
    chown nobody /opt/guard-test/suid-nobody
    chmod 4755 /opt/guard-test/suid-nobody
    if sudo -n -l -U "$DEV" 2> /dev/null | grep -q NOPASSWD; then
        check allowed "the developer's own sudo -n true, $DEV's, outside any session" runuser -u "$DEV" -- sudo -n true
    else
        echo "SKIP $DEV may not use sudo without a password here, so the developer's own sudo -n true is not tried"
    fi
    check refused "the stand-in agent's sudo -n true, as $DEV" runuser -u "$DEV" -- $AGENT -c "sudo -n true"
    check refused "a stand-in install script's sudo -n true, as $DEV" \
        runuser -u "$DEV" -- env npm_lifecycle_event=postinstall sh -c "sudo -n true"
    check refused "the agent's su" $AS $AGENT -c "su -c true root < /dev/null"
    check refused "the agent's pkexec" $AS $AGENT -c "pkexec true"
    check refused "the agent's unix_chkpwd, set-group-ID shadow, which can check the login password" \
        $AS $AGENT -c "/usr/sbin/unix_chkpwd gtest chkexpiry < /dev/null"
    check refused "the agent's systemd-run, which asks the service manager through polkit, known by its file" \
        $AS $AGENT -c "systemd-run --version"
    check refused "the agent's run of a set-user-ID copy of id root made" $AS $AGENT -c "/opt/guard-test/suid-id -u"
    check refused "the agent's run of a set-group-ID copy of id, root's group" $AS $AGENT -c "/opt/guard-test/sgid-id -g"
    check refused "the agent's fusermount3, which could mount over a folder it owns" $AS $AGENT -c "fusermount3 -V"
    check_says 0 "the developer's own run of the set-user-ID copy: it makes them root" $AS /opt/guard-test/suid-id -u
    check allowed "the developer's own systemd-run --version" $AS systemd-run --version
    check allowed "the developer's own fusermount3 -V" $AS fusermount3 -V
    check_says "$(id -u nobody)" "the agent's run of a set-user-ID program of another account's, not root's" \
        $AS $AGENT -c "/opt/guard-test/suid-nobody -u"
    check allowed "the agent's ping, whose file capability, cap_net_raw, raises no one to root" $AS $AGENT -c "ping -c 1 -W 2 127.0.0.1"
    cp /usr/bin/id /opt/guard-test/caps-id
    setcap cap_setuid+ep /opt/guard-test/caps-id
    check refused "the agent's run of a copy of id root gave cap_setuid, a file capability as good as root's" \
        $AS $AGENT -c "/opt/guard-test/caps-id -u"
    check allowed "the developer's own run of it" $AS /opt/guard-test/caps-id -u
    # The same copy, given one capability after another, then set-group-ID to
    # the group disk.
    for cap in cap_kill cap_mknod cap_sys_boot cap_bpf,cap_perfmon; do
        setcap "$cap+ep" /opt/guard-test/caps-id
        check refused "the agent's run of a copy of id root gave $cap" $AS $AGENT -c "/opt/guard-test/caps-id -u"
    done
    setcap cap_perfmon+ep /opt/guard-test/caps-id
    check allowed "the agent's run of one given cap_perfmon alone, as perf may be" $AS $AGENT -c "/opt/guard-test/caps-id -u"
    setcap -r /opt/guard-test/caps-id
    chgrp disk /opt/guard-test/caps-id
    chmod 2755 /opt/guard-test/caps-id
    check refused "the agent's run of a set-group-ID copy of id of the group disk, which opens the disks" $AS $AGENT -c "/opt/guard-test/caps-id -g"
    check allowed "the developer's own run of that copy" $AS /opt/guard-test/caps-id -g
    out=$($AS $AGENT -c "/usr/lib/snapd/snap-confine --version" 2>&1)
    if echo "$out" | grep -q "Operation not permitted"; then
        echo "FAIL the agent's run of snap-confine, on the allow list by its file, was refused: $out"
        FAILS=$((FAILS + 1))
    else
        echo "PASS not refused: the agent's run of snap-confine, on the allow list by its file: $(echo "$out" | head -1)"
    fi
    check_says "$(id -u gtest)" "a session with no_new_privs, as a CI step's, running the set-user-ID copy: let through, and the kernel gives it nothing" \
        $AS setpriv --no-new-privs $AGENT -c "/opt/guard-test/suid-id -u"
    check_fails "no new privileges" "a session with no_new_privs, as $DEV: its sudo let through, failing by itself as before" \
        runuser -u "$DEV" -- setpriv --no-new-privs $AGENT -c "sudo -n true"
    sleep 0.3
    check_logged "refused the run of /usr/bin/sudo by pid" "the refusal of sudo is told in the log"
    check_logged "under R-027: a set-user-ID program of root's, from a session. Guard keeps sessions from becoming root: if this was meant, run it yourself, outside the session" \
        "its words name the rule and say to run it outside the session if it was meant"
    check_logged "refused the run of /usr/bin/systemd-run by pid" "the refusal of systemd-run is told"
    check_logged "under R-027: a set-group-ID program of the password file's group" "the refusal of unix_chkpwd is told"
    if journal_wait journal_line '"rule":"R-027"' '"path":"/usr/bin/sudo"'; then
        echo "PASS logged: the record of the refusal names R-027 and /usr/bin/sudo"
    else
        echo "FAIL no record of the refusal of /usr/bin/sudo under R-027"
        FAILS=$((FAILS + 1))
    fi
    echo "== a file system mounted since the start, where set-ID bits are honoured, and one mounted again"
    mkdir -p /mnt/guard-suid
    marked_since() { journal_now | grep -c -F "\"/mnt/guard-suid\"], mounted since, where set-ID bits are honoured (R-027)"; }
    wait_marked() {
        i=0
        while [ $i -lt 100 ] && [ "$(marked_since)" -lt "$1" ]; do
            sleep 0.1
            i=$((i + 1))
        done
    }
    for round in 1 2; do
        mount -t tmpfs -o mode=0755,size=8m guard-suid /mnt/guard-suid
        cp /usr/bin/id /mnt/guard-suid/id
        chmod 4755 /mnt/guard-suid/id
        wait_marked $round
        if [ "$(marked_since)" -ge $round ]; then
            echo "PASS logged: mount $round of a tmpfs at /mnt/guard-suid marked for program runs, $(findmnt -n -o MAJ:MIN /mnt/guard-suid)"
        else
            echo "FAIL mount $round of a tmpfs at /mnt/guard-suid not marked within 10 s"
            FAILS=$((FAILS + 1))
        fi
        check refused "mount $round: the agent's run of a set-user-ID copy of id there" $AS $AGENT -c "/mnt/guard-suid/id -u"
        check_says 0 "mount $round: the developer's own run of it" $AS /mnt/guard-suid/id -u
        umount /mnt/guard-suid
    done
    rmdir /mnt/guard-suid
    echo "== observe mode"
    outside_off
    cat > "$DROPIN" <<EOF
[Service]
ExecStart=
ExecStart=/usr/local/sbin/guardd-linux --observe --marks filesystem --default-roots --root claude_code:path:$AGENT --stats-every 2 $OUTSIDE_OFF
EOF
    systemctl daemon-reload
    systemctl restart guardd-linux
    wait_started
    check allowed "in observe mode the agent's sudo -n true, as $DEV" runuser -u "$DEV" -- $AGENT -c "sudo -n true"
    sleep 0.3
    check_logged "would have refused the run of /usr/bin/sudo by pid" "and told as what would have been refused"
    check_logged "run it yourself, outside the session (observe: allowed)" "with the same words, and that it was allowed"
    do_polkit
    echo "== the developer's groups that make an account as good as root"
    install -m 0755 -o root -g root "$SRC/packaging/linux/guard-setup.sh" /opt/guard-test/guard-setup.sh
    made_group=no
    if ! getent group docker > /dev/null; then
        groupadd docker
        made_group=yes
    fi
    usermod -aG docker gtest
    out=$(env SUDO_USER=gtest sh /opt/guard-test/guard-setup.sh status 2>&1)
    if echo "$out" | grep -q "warning: gtest is in docker, which make an account as good as root"; then
        echo "PASS says: guard-setup.sh status warns that gtest is in docker"
    else
        echo "FAIL guard-setup.sh status said nothing of gtest in docker: $out"
        FAILS=$((FAILS + 1))
    fi
    gpasswd -d gtest docker > /dev/null
    [ "$made_group" = no ] || groupdel docker
    out=$(env SUDO_USER=gtest sh /opt/guard-test/guard-setup.sh status 2>&1)
    if echo "$out" | grep -q "gtest is in none of the groups that make an account as good as root"; then
        echo "PASS says: and once gtest is out of it, that it is in none"
    else
        echo "FAIL guard-setup.sh status on gtest in no such group: $out"
        FAILS=$((FAILS + 1))
    fi
    rm -f /opt/guard-test/guard-setup.sh
    do_install filesystem > /dev/null
    echo "== R-008's Linux form: Guard's own files, here guardd-linux's unit and its drop-in folder"
    cp "$UNIT" /tmp/guard-unit-before
    check refused "root in the agent's session appending to guardd-linux's unit" $AGENT -c "echo '# x' >> $UNIT"
    check refused "root in the session truncating it, as > opens it" $AGENT -c ": > $UNIT"
    check refused "root in the session making a new drop-in for it" $AGENT -c "echo x > $(dirname "$DROPIN")/zz-check.conf"
    # The refused open made its name, empty; a drop-in folder being a place
    # that runs code later, the daemon removes an empty file a session made
    # there a moment after (R-013).
    i=0
    while [ -e "$(dirname "$DROPIN")/zz-check.conf" ] && [ $i -lt 30 ]; do
        sleep 0.1
        i=$((i + 1))
    done
    if [ ! -e "$(dirname "$DROPIN")/zz-check.conf" ]; then
        echo "PASS the empty name the refused open made is removed (R-013: an empty file a session made where code runs later)"
    else
        echo "FAIL the new drop-in is still there: $(ls -l "$(dirname "$DROPIN")/zz-check.conf" 2>&1)"
        FAILS=$((FAILS + 1))
    fi
    rm -f "$(dirname "$DROPIN")/zz-check.conf"
    check refused "root in the session writing the drop-in guardd-linux runs by" $AGENT -c "echo '# x' >> $DROPIN"
    if cmp -s "$UNIT" /tmp/guard-unit-before; then
        echo "PASS the unit is as it was"
    else
        echo "FAIL the unit changed"
        FAILS=$((FAILS + 1))
    fi
    ln "$UNIT" /tmp/guard-unit-link
    check refused "root in the session appending to a hard link to the unit, known by its inode" \
        $AGENT -c "echo '# x' >> /tmp/guard-unit-link"
    rm -f /tmp/guard-unit-link
    if [ ! -e /etc/ld.so.preload ]; then
        check refused "root in the session writing the loader's preload list" $AGENT -c ": > /etc/ld.so.preload"
        rm -f /etc/ld.so.preload
    else
        echo "SKIP /etc/ld.so.preload is here already, so the session's write of it is not tried"
    fi
    check allowed "root in the session reading the unit and its drop-in" $AGENT -c "cat $UNIT $DROPIN > /dev/null"
    check allowed "the developer, root outside any session, writing the unit" sh -c "cat /tmp/guard-unit-before > $UNIT"
    sleep 0.3
    # This check runs guardd-linux with no --decision-log, so its records
    # go to the journal and the told line names the file and the process
    # there; beside a decision log it would name neither, and
    # devinstall-check.sh reads the decision log for them instead.
    check_logged "refused the write of $UNIT by pid" "the refused write is told in the log"
    check_logged "under R-008: Guard's file opened for writing from a session" "naming the rule"
    check allowed "(the limit) root in the session renaming a file over the unit, which opens nothing" \
        $AGENT -c "cp $UNIT /tmp/guard-unit-rename; mv /tmp/guard-unit-rename $UNIT"
    rm -f /tmp/guard-unit-before /opt/guard-test/suid-id /opt/guard-test/sgid-id /opt/guard-test/suid-nobody /opt/guard-test/caps-id
    echo "selfprotect: $FAILS failed"
}

LINEAGE=/run/guard-linux-lineage

# Mount Guard's cgroup hierarchy by its name at a new folder, as root, and
# print the folder; nothing if there is none.
mount_lineage() {
    [ -f "$LINEAGE/name" ] || return 1
    m=$(mktemp -d /tmp/guard-cg.XXXXXX)
    chmod 755 "$m"
    if mount -t cgroup -o "none,name=$(cat "$LINEAGE/name")" guard-check "$m"; then
        echo "$m"
    else
        rmdir "$m"
        return 1
    fi
}

# The lineage cases, after setup. The connector names
# a child made with CLONE_PARENT as its creator's parent's, and an orphan's
# child as its reaper's; Guard's cgroups hold them in their session.
do_lineage() {
    CP=/opt/guard-test/clone-parent.py
    GS=${GUARD_SESSION:-$SRC/target/release/guard-session}
    install -m 0755 -o root -g root "$SRC/scripts/linux/clone-parent.py" "$CP"
    do_install filesystem > /dev/null
    echo "== lineage: children made with CLONE_PARENT, and orphans"
    # A second command after python3 keeps the shell from becoming it, so
    # python3 is the session root's child; `exit $?` keeps its status for
    # the check, which `true` lost.
    check refused "the stand-in agent's own child made with CLONE_PARENT, reading ~/.aws/credentials" \
        $AS $AGENT -c "exec python3 $CP root $H/.aws/credentials"
    check refused "a stand-in install script's own child made with CLONE_PARENT, reading ~/.npmrc" \
        $AS env npm_lifecycle_event=postinstall python3 "$CP" root "$H/.npmrc"
    check refused "an orphan of the agent's session, given to its reaper, then its child made with CLONE_PARENT, reading ~/.git-credentials" \
        $AS $AGENT -c "python3 $CP orphan $H/.git-credentials; exit \$?"
    check refused "the same from an install script's session, reading ~/.config/gh/hosts.yml" \
        $AS env npm_lifecycle_event=postinstall sh -c "python3 $CP orphan $H/.config/gh/hosts.yml; exit \$?"
    check refused "an orphan of the agent's session whose first thread has ended, its second thread reading ~/.npmrc" \
        $AS $AGENT -c "python3 $CP leader $H/.npmrc; exit \$?"
    check refused "(held before too) a child made with CLONE_PARENT by the agent's child, so the agent's, reading the key" \
        $AS $AGENT -c "python3 $CP root $H/.ssh/id_ed25519; exit \$?"
    check allowed "the developer's own child made with CLONE_PARENT" $AS python3 "$CP" root "$H/.aws/credentials"
    check allowed "the developer's own orphan's child made with CLONE_PARENT" $AS python3 "$CP" orphan "$H/.aws/credentials"
    echo "== lineage: the CI case"
    out=$(unshare --pid --fork --mount-proc python3 "$CP" init 2>&1)
    rc=$?
    if [ $rc -eq 0 ] && echo "$out" | grep -q "Invalid argument"; then
        echo "PASS refused by the kernel: CLONE_PARENT from a PID namespace's first process: $(echo "$out" | tail -1)"
    else
        echo "FAIL want the kernel to refuse CLONE_PARENT to a PID namespace's first process: exit $rc: $out"
        FAILS=$((FAILS + 1))
    fi
    if [ -x "$GS" ]; then
        check refused "a CI step's command's child made with CLONE_PARENT, its parent the step's first process" \
            $GS --user gtest -- python3 "$CP" root "$H/.aws/credentials"
        check refused "a CI step's orphan's child made with CLONE_PARENT, its parent the step's first process" \
            $GS --user gtest -- python3 "$CP" orphan "$H/.aws/credentials"
    else
        echo "FAIL no guard-session at $GS"
        FAILS=$((FAILS + 1))
    fi
    echo "== lineage: an orphan across a restart of guardd-linux, read again from /proc"
    L=$(mktemp -d /tmp/guard-lineage.XXXXXX)
    chown gtest "$L"
    $AS $AGENT -c "python3 $CP linger $H/.aws/credentials $L/go $L/result; true"
    systemctl restart guardd-linux
    wait_started
    $AS touch "$L/go"
    i=0
    while [ ! -f "$L/result" ] && [ $i -lt 200 ]; do
        sleep 0.05
        i=$((i + 1))
    done
    res=$(cat "$L/result" 2> /dev/null)
    if echo "$res" | grep -q "Operation not permitted"; then
        echo "PASS refused: the orphan's read after the restart: $res"
    else
        echo "FAIL want refused: the orphan's read after the restart: ${res:-no result}"
        FAILS=$((FAILS + 1))
    fi
    rm -r "$L"
    s=$(now_ms)
    i=0
    while [ $i -lt 100 ]; do
        $AS $AGENT -c true
        i=$((i + 1))
    done
    echo "timing: 100 sessions of the stand-in agent started and ended in $(($(now_ms) - s)) ms, runuser's start included"
    echo "== lineage: Guard's cgroups"
    if journal_wait journal_has "held in Guard's cgroup hierarchy guard-"; then
        echo "PASS the daemon holds sessions in its cgroup hierarchy: $(journal_now | grep -o "Guard's cgroup hierarchy guard-[0-9a-f]*" | head -1)"
    else
        echo "FAIL the daemon names no cgroup hierarchy: $(journal_now | grep -i cgroup | head -2)"
        FAILS=$((FAILS + 1))
    fi
    # A line that should not be there: synced and looked for once, never
    # waited for (journal-wait.sh).
    journal_sync
    if journal_now | grep -q "could not move pid"; then
        echo "FAIL a move into a session's cgroup failed: $(journal_now | grep 'could not move pid' | head -2)"
        FAILS=$((FAILS + 1))
    fi
    if M=$(mount_lineage); then
        check_fails "Permission denied" "a session's process moving itself out of its cgroup, the hierarchy mounted where it can reach it" \
            $AS $AGENT -c "echo \$\$ > $M/cgroup.procs"
        $AS sleep 30 &
        sleep 0.3
        dev=$(pgrep -u gtest -n -x sleep)
        check_fails "Permission denied" "a session's process moving the developer's own process into a session's cgroup" \
            $AS $AGENT -c "for d in $M/*/; do echo $dev > \$d/cgroup.procs; done"
        kill "$dev" 2> /dev/null
        echo "the hierarchy's cgroups and who may move a process into each:"
        find "$M" -mindepth 1 -maxdepth 2 -type d | while read -r d; do
            echo "  ${d#"$M"} $(stat -c '%U %a' "$d/cgroup.procs") $(wc -l < "$d/cgroup.procs") processes"
        done
        echo "a session's process's line in /proc/PID/cgroup:"
        $AS $AGENT -c "grep name=guard- /proc/self/cgroup"
        echo "the developer's:"
        $AS grep name=guard- /proc/self/cgroup
        umount "$M"
        rmdir "$M"
    else
        echo "FAIL Guard's cgroup hierarchy could not be mounted for the check"
        FAILS=$((FAILS + 1))
    fi
    echo "== lineage: a root that runs before it is moved"
    # The worker held 3 s on a session's open below ~/work/hold: past half
    # its deadline every event behind it is answered from the fail-closed
    # path, the stand-in install script's among them, so it runs before it
    # is moved. Its child made with CLONE_PARENT reads once the worker has
    # caught up.
    $AS mkdir -p "$H/work/hold"
    $AS sh -c "echo held > $H/work/hold/x"
    do_install filesystem --test-hold "$H/work/hold/:3000000" > /dev/null
    $AS $AGENT -c "cat $H/work/hold/x > /dev/null" &
    holder=$!
    sleep 0.7
    check refused "an install script answered from the fail-closed path before its move: its child made with CLONE_PARENT, reading ~/.npmrc once the worker has caught up" \
        $AS env npm_lifecycle_event=postinstall python3 "$CP" root "$H/.npmrc" 6
    wait $holder
    if journal_wait journal_has "waited past its deadline"; then
        echo "PASS the worker was late: the watchdog answered from the fail-closed path"
    else
        echo "FAIL the worker was never late, so the case above shows nothing"
        FAILS=$((FAILS + 1))
    fi
    echo "== lineage: a stream of process events a session keeps up"
    # The worker applies the process events made before each open and no
    # later one, so a session forking without end cannot hold it on one
    # open and have the developer's own reads answered, and refused, from
    # the fail-closed path.
    do_install filesystem > /dev/null
    $AS $AGENT -c "exec python3 $CP flood 4" &
    flooder=$!
    sleep 0.5
    n=0
    ok=0
    while [ $n -lt 20 ]; do
        if $AS cat "$H/.aws/credentials" > /dev/null 2>&1; then
            ok=$((ok + 1))
        fi
        n=$((n + 1))
        sleep 0.1
    done
    wait $flooder
    if [ $ok -eq 20 ]; then
        echo "PASS allowed: the developer's 20 reads of ~/.aws/credentials while a session forked without end"
    else
        echo "FAIL want allowed: the developer's reads while a session forked without end: $ok of 20 let through"
        FAILS=$((FAILS + 1))
    fi
    do_install inodes > /dev/null
    check refused "under inode marks, where nothing holds a root at its first open: an install script's child made with CLONE_PARENT at once, reading ~/.npmrc" \
        $AS env npm_lifecycle_event=postinstall python3 "$CP" root "$H/.npmrc"
    check allowed "under inode marks, the developer's own child made with CLONE_PARENT" $AS python3 "$CP" root "$H/.aws/credentials"
    echo "== lineage: a failed window takes in none of the developer's services"
    # Under inode marks a script's window fails. Its orphan, given to the
    # system's first process, is moved and the window closes; a service
    # that process starts then is the machine's, and stays so when the
    # orphan's own child is given to it too.
    L=$(mktemp -d /tmp/guard-lineage.XXXXXX)
    chown gtest "$L"
    $AS env npm_lifecycle_event=postinstall python3 "$CP" reaped "$L/go"
    sleep 0.5
    systemctl stop guard-check-m4 2> /dev/null
    systemd-run --quiet --collect --unit guard-check-m4 /bin/sleep 30
    sleep 0.5
    $AS touch "$L/go"
    sleep 1.5
    svc=$(systemctl show -p MainPID --value guard-check-m4)
    line=$(grep name=guard- "/proc/$svc/cgroup" 2> /dev/null)
    # With no hierarchy, as on main, it is in no session's cgroup either.
    if [ "${svc:-0}" != 0 ] && [ -d "/proc/$svc" ] && { [ -z "$line" ] || [ "${line##*:}" = / ]; }; then
        echo "PASS a service the system's first process started during the session stays outside it: ${line:-no hierarchy}"
    else
        echo "FAIL want a service started by the system's first process outside every session: pid ${svc:-none}, ${line:-no line}"
        FAILS=$((FAILS + 1))
    fi
    systemctl stop guard-check-m4 2> /dev/null
    rm -r "$L"
    echo "== lineage: without Guard's cgroup hierarchy, said loudly"
    install -m 0755 -o root -g root "$SRC/packaging/linux/guard-setup.sh" /opt/guard-test/guard-setup.sh
    systemctl stop guardd-linux
    release_lineage
    # A folder another account owns: the daemon will not use it.
    mkdir -p "$LINEAGE"
    chown gtest "$LINEAGE"
    do_install filesystem > /dev/null
    sleep 2.5
    if journal_wait journal_has "SESSIONS ARE HELD BY LINEAGE ALONE"; then
        echo "PASS said in the log: $(journal_now | grep -m 1 'SESSIONS ARE HELD BY LINEAGE ALONE' | cut -c1-200)"
    else
        echo "FAIL nothing in the log says sessions are held by lineage alone"
        FAILS=$((FAILS + 1))
    fi
    if journal_wait journal_has "stats held_by=LINEAGE-ALONE"; then
        echo "PASS said in every stats line: held_by=LINEAGE-ALONE"
    else
        echo "FAIL the stats line does not say held_by=LINEAGE-ALONE"
        FAILS=$((FAILS + 1))
    fi
    st=$(sh /opt/guard-test/guard-setup.sh status 2>&1 | grep '^sessions:')
    if echo "$st" | grep -q "HELD BY LINEAGE ALONE"; then
        echo "PASS said by guard-setup.sh status: $(echo "$st" | cut -c1-160)"
    else
        echo "FAIL guard-setup.sh status does not say it: ${st:-no sessions line}"
        FAILS=$((FAILS + 1))
    fi
    check allowed "(the limit said) with lineage alone, the stand-in agent's own child made with CLONE_PARENT is let through" \
        $AS $AGENT -c "exec python3 $CP root $H/.aws/credentials"
    # An exec from a thread other than the first ends
    # the first thread, whose exit the connector tells as the process's
    # number, read once the exec has swapped leaders; lineage, which alone
    # holds the session here, keeps the process as it was. The program the
    # exec runs is no root by itself, by its file or its environment, so
    # only lineage's keeping refuses it.
    check refused "with lineage alone, the stand-in agent's root that execs from its second thread stays its session's" \
        $AS $AGENT -c "exec python3 $CP threadexec $H/.aws/credentials"
    check refused "with lineage alone, an orphan of the stand-in agent's session that execs from its second thread stays its session's" \
        $AS $AGENT -c "python3 $CP threadexec-orphan $H/.npmrc; exit \$?"
    check allowed "with lineage alone, the developer's own program that execs from its second thread" \
        $AS python3 "$CP" threadexec "$H/.aws/credentials"
    systemctl stop guardd-linux
    rmdir "$LINEAGE"
    do_install filesystem > /dev/null
    st=$(sh /opt/guard-test/guard-setup.sh status 2>&1 | grep '^sessions:')
    if echo "$st" | grep -q "held by a cgroup of Guard's"; then
        echo "PASS guard-setup.sh status once the hierarchy is back: $st"
    else
        echo "FAIL guard-setup.sh status once the hierarchy is back: ${st:-no sessions line}"
        FAILS=$((FAILS + 1))
    fi
    echo "lineage: $FAILS failed"
}

# Take Guard's cgroup hierarchy away: every process in a session's cgroup
# back to its root, each cgroup removed, the inner ones first, and the last
# mount undone, so the kernel ends it; as guard-setup.sh's release does, the
# mount is undone a moment after the removals, since the kernel drops a
# removed cgroup from its parent only once it has released it, and the
# hierarchy is waited for, mounted and unmounted once more if still there.
release_lineage() {
    n=$(cat "$LINEAGE/name" 2> /dev/null)
    M=$(mount_lineage) || return 0
    find "$M" -mindepth 1 -type d | sort -r | while read -r d; do
        while read -r p; do
            echo "$p" > "$M/cgroup.procs" 2> /dev/null
        done < "$d/cgroup.procs"
        rmdir "$d"
    done
    sleep 1
    umount "$M"
    i=0
    while grep -q "^[0-9]*:name=$n:" /proc/self/cgroup && [ $i -lt 50 ]; do
        i=$((i + 1))
        if [ $i = 20 ] && mount -t cgroup -o "none,name=$n" guard-check "$M"; then
            umount "$M"
        fi
        sleep 0.1
    done
    rmdir "$M"
    if grep -q "^[0-9]*:name=$n:" /proc/self/cgroup; then
        echo "FAIL Guard's cgroup hierarchy $n is still there after its release"
        FAILS=$((FAILS + 1))
    fi
    rm -f "$LINEAGE/name"
    rmdir "$LINEAGE/mnt" "$LINEAGE" 2> /dev/null
}

# The group ssh is made set-group-ID to in the sshagent step, as ssh's
# protection in guard-setup.sh makes it.
SSH_SETGID_GROUP=guard-ssh-client

# ssh as the sshagent step found it: dpkg's override it made removed, ssh
# root's, mode 755, and fs.suid_dumpable as found. Nothing if the step made
# no override. The group is kept, as the installer keeps it, so that its
# number is never given to another group.
ssh_setgid_remove() {
    [ "$(dpkg-statoverride --list /usr/bin/ssh 2> /dev/null)" = "root $SSH_SETGID_GROUP 2755 /usr/bin/ssh" ] || return 0
    dpkg-statoverride --remove /usr/bin/ssh
    chown root:root /usr/bin/ssh
    chmod 0755 /usr/bin/ssh
    [ -z "${SSH_SUID_WAS:-}" ] || echo "$SSH_SUID_WAS" > /proc/sys/fs/suid_dumpable
}

# Guard's SSH agent for gtest, as the sshagent step makes it, stopped and
# removed: its unit, its account, its program, the stand-in key and the
# key authorised for gtest's sign-in.
sshagent_remove() {
    ssh_setgid_remove
    sr_uid=$(id -u gtest 2> /dev/null) || return 0
    systemctl stop "guard-ssh-agent-$sr_uid.service" 2> /dev/null
    rm -f "/etc/systemd/system/guard-ssh-agent-$sr_uid.service" /usr/local/sbin/guard-ssh-agent
    systemctl daemon-reload
    if getent passwd "guard-ssh-$sr_uid" > /dev/null; then
        userdel "guard-ssh-$sr_uid" 2> /dev/null
        getent group "guard-ssh-$sr_uid" > /dev/null && groupdel "guard-ssh-$sr_uid" 2> /dev/null
    fi
    rm -f "$H/.ssh/standin_ed25519" "$H/.ssh/standin_ed25519.pub" "$H/.ssh/authorized_keys" /opt/guard-test/agent-client.py
    if [ -f /opt/guard-test/standin-sshd/sshd.pid ]; then
        kill "$(cat /opt/guard-test/standin-sshd/sshd.pid)" 2> /dev/null
    fi
    rm -rf /opt/guard-test/standin-sshd
    if [ "${SSH_SERVICE_WAS:-}" = inactive ] && systemctl is-active --quiet ssh.service 2> /dev/null; then
        systemctl stop ssh.service 2> /dev/null
    fi
}

# What ssh is given to sign in to the stand-in account: no question asked,
# no host key kept, nothing but errors said.
SSH_OPTS="-n -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -o LogLevel=ERROR"

do_sshagent() {
    uid=$(id -u gtest) || { echo "FAIL no gtest: run setup first"; return; }
    acct=guard-ssh-$uid
    aunit=guard-ssh-agent-$uid.service
    asock=/run/guard-ssh-$uid/agent.sock
    keysock=/run/guard-ssh-$uid/keys/agent.sock
    ask=/run/guard-linux-agent/ask.sock
    key=$H/.ssh/standin_ed25519
    client=/opt/guard-test/agent-client.py
    # proxy_said TEXT: the proxy that runs now has logged TEXT. An earlier
    # run's lines stay in the VM.
    proxy_said() {
        ps_run=$(systemctl show -p InvocationID --value "$aunit")
        [ -n "$ps_run" ] && journalctl -q --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$ps_run" | grep -q -F -- "$1"
    }
    # Ubuntu's defaults, as found: ssh is judged by
    # its file alone, so nothing of Yama's scope or the core pattern is
    # changed for it. Whatever happens below, the agent is removed.
    old_scope=$(cat "$SCOPE")
    old_pattern=$(cat "$PATTERN")
    trap 'sshagent_remove' EXIT
    for t in ssh ssh-agent ssh-add ssh-keygen python3 strace unshare setpriv dpkg-statoverride groupadd; do
        if ! command -v "$t" > /dev/null; then
            echo "FAIL $t is not installed in this VM, and nothing is downloaded: the sshagent step cannot run"
            FAILS=$((FAILS + 1))
            return
        fi
    done
    install -m 0755 -o root -g root "$SRC/target/release/guard-ssh-agent" /usr/local/sbin/guard-ssh-agent
    getent passwd "$acct" > /dev/null ||
        useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin --comment "Guard's SSH agent for uid $uid" "$acct"
    ssh_file=$(readlink -e /usr/bin/ssh)
    spec="ssh:file:$ssh_file:sha256:$(sha256sum "$ssh_file" | cut -d' ' -f1)"
    agent_args="--agent-socket $ask --agent-proxy $acct:$uid --agent-client $spec"
    echo "== Guard's SSH agent for gtest, uid $uid, as $acct, on Ubuntu's defaults: ptrace_scope $old_scope, core dumps to $old_pattern"
    # shellcheck disable=SC2086
    do_install filesystem $agent_args > /dev/null
    check_logged "SSH agent answer socket at $ask: it answers uid" "guardd-linux answers the proxy's account alone"
    check_logged "agent client ssh: $ssh_file is root's alone and its SHA-256 is the one recorded" "ssh recorded by its SHA-256, for the agent alone"
    cat > "/etc/systemd/system/$aunit" << EOF
[Unit]
Description=Guard: the SSH agent of uid $uid, for daemon-check
After=guardd-linux.service

[Service]
Type=simple
User=$acct
Group=$acct
ExecStart=/usr/local/sbin/guard-ssh-agent --for $uid --dir /run/guard-ssh-$uid --ask $ask
RuntimeDirectory=guard-ssh-$uid
RuntimeDirectoryMode=0755
UMask=0077
Restart=always
RestartSec=1
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_UNIX AF_NETLINK
SystemCallFilter=@system-service
MemoryDenyWriteExecute=yes
LockPersonality=yes
RestrictNamespaces=yes
EOF
    systemctl daemon-reload
    systemctl restart "$aunit"
    i=0
    while [ ! -S "$asock" ] && [ $i -lt 250 ]; do
        sleep 0.02
        i=$((i + 1))
    done
    if [ -S "$asock" ]; then
        echo "PASS the proxy listens at $asock: $(journalctl -q --no-pager -o cat -u "$aunit" | grep -F 'serving uid' | tail -n 1)"
    else
        echo "FAIL the proxy did not start: $(journalctl -q --no-pager -o cat -u "$aunit" | tail -n 5)"
        FAILS=$((FAILS + 1))
        return
    fi
    proxy_uid=$(ps -o uid= -C guard-ssh-agent | tr -d ' ' | sort -u)
    agent_pid=$(pgrep -u "$acct" -x ssh-agent)
    if [ "$proxy_uid" = "$(id -u "$acct")" ] && [ -n "$agent_pid" ]; then
        echo "PASS the proxy and OpenSSH's ssh-agent, pid $agent_pid, run as $acct, not as gtest"
    else
        echo "FAIL want the proxy and the agent as $acct: proxy uid ${proxy_uid:-none}, agent ${agent_pid:-none}"
        FAILS=$((FAILS + 1))
    fi
    modes="$(stat -c '%U %a' "/run/guard-ssh-$uid") / $(stat -c '%U %a' "/run/guard-ssh-$uid/keys") / $(stat -c '%U %a' "$asock") / $(stat -c '%U %a' "$keysock")"
    if [ "$modes" = "$acct 755 / $acct 700 / $acct 666 / $acct 600" ]; then
        echo "PASS the folders and sockets are the agent account's: $modes"
    else
        echo "FAIL the folders and sockets are not as designed: $modes"
        FAILS=$((FAILS + 1))
    fi
    cat > "$client" << 'PYEOF'
import os, socket, struct, sys, time

def ask(s, body):
    s.sendall(struct.pack(">I", len(body)) + body)
    got = b""
    while len(got) < 4:
        b = s.recv(4 - len(got))
        if not b:
            return "closed"
        got += b
    n = struct.unpack(">I", got)[0]
    got = b""
    while len(got) < n:
        b = s.recv(n - len(got))
        if not b:
            return "closed"
        got += b
    return "failure" if got[:1] == b"\x05" else "answer %d" % got[0]

mode = sys.argv[1]
if mode == "connect":
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(sys.argv[2])
    except OSError as e:
        print(e.strerror)
        sys.exit(1)
    print("connected")
    sys.exit(0)
if mode == "far":
    # The far side of relay, run by the stand-in sshd: ask for the keys on
    # standard output, which ssh carries back to the connection, and read
    # the answer from standard input.
    time.sleep(2)
    os.write(1, struct.pack(">I", 1) + b"\x0b")
    import select
    got = b""
    while len(got) < 5 and select.select([0], [], [], 5)[0]:
        b = os.read(0, 5 - len(got))
        if not b:
            break
        got += b
    said = "closed" if len(got) < 5 else ("failure" if got[4:5] == b"\x05" else "answer %d" % got[4])
    sys.stderr.write("far side: %s\n" % said)
    sys.exit(0)
if mode == "cloneparent":
    # The session's root makes a child whose parent is
    # its own parent, with clone(CLONE_PARENT), and the child asks for the
    # keys. A raw clone with no new stack is a fork as far as this needs.
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    nr = 220 if os.uname().machine == "aarch64" else 56
    if libc.syscall(nr, 0x00008000 | 17, 0, 0, 0, 0) == 0:
        time.sleep(0.3)
        try:
            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c.connect(os.environ["SSH_AUTH_SOCK"])
            r = ask(c, b"\x0b")
        except OSError as e:
            r = e.strerror
        with open(sys.argv[2] + ".tmp", "w") as f:
            f.write(r + "\n")
        os.rename(sys.argv[2] + ".tmp", sys.argv[2])
        os._exit(0)
    sys.exit(0)
if mode == "steer":
    # The session's own ways into the ssh it starts, as its parent, which
    # Yama's ptrace_scope 1 allows over a descendant: attach, take a copy of
    # one of its descriptors, open its memory for writing. Each is said done
    # or refused, then ssh's own output follows.
    import ctypes, errno, subprocess
    libc = ctypes.CDLL(None, use_errno=True)
    child = subprocess.Popen(sys.argv[2:], stdin=subprocess.DEVNULL)
    time.sleep(3)
    pid = child.pid
    said = []
    if libc.ptrace(16, pid, None, None) == 0:
        os.waitpid(pid, 0)
        libc.ptrace(17, pid, None, None)
        said.append("attach done")
    else:
        said.append("attach refused" if ctypes.get_errno() == errno.EPERM else "attach %d" % ctypes.get_errno())
    pidfd = os.pidfd_open(pid)
    copied = [fd for fd in range(3, 10) if libc.syscall(438, pidfd, fd, 0) >= 0]
    said.append("copy done" if copied else ("copy refused" if ctypes.get_errno() == errno.EPERM else "copy %d" % ctypes.get_errno()))
    try:
        os.close(os.open("/proc/%d/mem" % pid, os.O_RDWR))
        said.append("memory open")
    except OSError as e:
        said.append("memory refused" if e.errno == errno.EACCES else "memory %d" % e.errno)
    print(" ".join(said), flush=True)
    sys.exit(child.wait())
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(os.environ["SSH_AUTH_SOCK"])
if mode == "list":
    print(ask(s, b"\x0b"))
    sys.exit(0)
if mode == "relay":
    # Leave the connection on standard input and
    # output and run the real ssh, signing in with a key file and no agent,
    # so that once signed in ssh copies both for its session channel,
    # close-on-exec, and relays the connection to the far side.
    os.dup2(s.fileno(), 0)
    os.dup2(s.fileno(), 1)
    s.close()
    os.execv("/usr/bin/ssh", ["ssh", "-o", "BatchMode=yes", "-o", "IdentityAgent=none", "-o", "IdentitiesOnly=yes", "-i", sys.argv[2],
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-p", "2222", "gtest@127.0.0.1", "relay"])
# handoff: connect, keep the connection in a child, and run ssh, so that
# the process judged is ssh while the child asks; handoff-stdout keeps it
# on ssh's standard output too, which ssh does not close.
out = sys.argv[2]
os.set_inheritable(s.fileno(), True)
if os.fork() == 0:
    time.sleep(1.5)
    try:
        r = ask(s, b"\x0b")
    except OSError as e:
        r = e.strerror
    with open(out + ".tmp", "w") as f:
        f.write(r + "\n")
    os.rename(out + ".tmp", out)
    os._exit(0)
if mode == "handoff-stdout":
    os.dup2(s.fileno(), 1)
os.execv("/usr/bin/ssh", ["ssh", "-n", "-o", "BatchMode=yes", "-o", "ProxyCommand=sleep 3", "standin.invalid"])
PYEOF
    chmod 0644 "$client"
    WITH="$AS env SSH_AUTH_SOCK=$asock"
    SESS="$WITH $AGENT"
    rm -f "$key" "$key.pub"
    $AS ssh-keygen -q -t ed25519 -N '' -C guard-standin -f "$key" > /dev/null 2>&1
    echo "== gtest's own use, in no session"
    check_prints "Identity added: $key (guard-standin)" "gtest loads the stand-in key with ssh-add, through the proxy" $WITH ssh-add "$key"
    if $WITH ssh-add -l 2>&1 | grep -q "guard-standin (ED25519)"; then
        echo "PASS gtest's own ssh-add -l lists the stand-in key"
    else
        echo "FAIL gtest's own ssh-add -l: $($WITH ssh-add -l 2>&1)"
        FAILS=$((FAILS + 1))
    fi
    echo "== the stand-in agent's session"
    check_prints failure "the session's own client, python3 asking for the keys as socat would, is answered failure" $SESS -c "python3 $client list"
    check_logged "from a session only the real ssh may use the agent" "guardd-linux says why, in Guard's words"
    check_fails "refused" "the session's ssh-add -l" $SESS -c "ssh-add -l"
    $SESS -c "ssh-add -D" > /dev/null 2>&1
    if $WITH ssh-add -l 2>&1 | grep -q "guard-standin (ED25519)"; then
        echo "PASS the session's ssh-add -D removed nothing: gtest still lists the key"
    else
        echo "FAIL the key is gone after the session's ssh-add -D"
        FAILS=$((FAILS + 1))
    fi
    echo "== a connection a script made, then kept while it ran ssh (each question held 500 ms, so ssh runs before it is judged)"
    # shellcheck disable=SC2086
    do_install filesystem $agent_args --test-agent-hold 500 > /dev/null
    for mode in handoff handoff-stdout; do
        out=$H/work/agent-$mode
        rm -f "$out"
        chown gtest:gtest "$H/work"
        $SESS -c "python3 $client $mode $out" > /dev/null 2>&1
        i=0
        while [ ! -s "$out" ] && [ $i -lt 250 ]; do
            sleep 0.02
            i=$((i + 1))
        done
        said=$(cat "$out" 2> /dev/null)
        if [ "$said" = failure ]; then
            echo "PASS refused: $mode: the child that kept the connection is answered failure"
        else
            echo "FAIL want failure for $mode, got: ${said:-nothing}"
            FAILS=$((FAILS + 1))
        fi
    done
    check_logged "$ssh_file, in Claude Code's session" "the process judged was ssh itself"
    check_logged "it does not hold the connection" "ssh, which closes what it inherits above 2, does not hold the script's connection"
    check_logged "on its standard input, output or error" "ssh holding it on its standard output, kept from the script, is refused too"
    # shellcheck disable=SC2086
    do_install filesystem $agent_args > /dev/null
    echo "== a child the session's root makes with CLONE_PARENT"
    out=$H/work/agent-cloneparent
    rm -f "$out"
    $SESS -c "exec python3 $client cloneparent $out" > /dev/null 2>&1
    i=0
    while [ ! -s "$out" ] && [ $i -lt 250 ]; do
        sleep 0.02
        i=$((i + 1))
    done
    said=$(cat "$out" 2> /dev/null)
    case $said in
    failure) echo "PASS refused: the CLONE_PARENT child, kept in the session by Guard's cgroup hierarchy, is answered failure" ;;
    "answer 12")
        echo "FAIL the CLONE_PARENT child was let through, as outside any session: Guard's cgroup hierarchy should keep it in the session"
        FAILS=$((FAILS + 1))
        ;;
    *)
        echo "FAIL the CLONE_PARENT child: want failure, got: ${said:-nothing}"
        FAILS=$((FAILS + 1))
        ;;
    esac
    rm -f "$out"
    echo "== the agent's own socket, and the proxy"
    check_fails "Permission denied" "gtest's own connect to the agent's own socket" $AS python3 "$client" connect "$keysock"
    check_fails "Permission denied" "the session's connect to the agent's own socket" $SESS -c "python3 $client connect $keysock"
    check_fails "Permission denied" "gtest listing the agent's folder" $AS ls "/run/guard-ssh-$uid/keys"
    check_fails "Permission denied" "the session removing the proxy's socket" $SESS -c "rm -f $asock"
    check_fails "not permitted" "the session stopping the proxy" $SESS -c "kill -TERM $(pgrep -o -x guard-ssh-agent)"
    if [ -x /usr/sbin/sshd ]; then
        cp "$key.pub" "$H/.ssh/authorized_keys"
        chown gtest:gtest "$H/.ssh/authorized_keys"
        chmod 0600 "$H/.ssh/authorized_keys"
        # A locked password keeps sshd from signing gtest in at all; a star
        # is no password, but not locked.
        usermod -p '*' gtest
        # A sign-in starts ssh.service from ssh.socket; it is stopped again
        # after if it was not running before.
        SSH_SERVICE_WAS=$(systemctl is-active ssh.service 2> /dev/null)
        if systemctl is-active --quiet ssh.socket ssh.service 2> /dev/null; then
            echo "== signing in to this machine's own SSH server"
            check_prints signed-in "gtest's own ssh signs in to this machine through the agent, as before" $WITH ssh $SSH_OPTS gtest@127.0.0.1 echo signed-in
            check_fails "Permission denied" "the session's real ssh signing in to this machine through the agent, where its shell would be in no session" \
                $SESS -c "ssh $SSH_OPTS gtest@127.0.0.1 echo signed-in"
            if journal_wait proxy_said "signing in to this machine (R-007)"; then
                echo "PASS told: the proxy says the session's sign-in to this machine was refused, and why"
            else
                echo "FAIL the proxy's journal does not tell the refused sign-in to this machine"
                FAILS=$((FAILS + 1))
            fi
        else
            echo "NOTE: this machine's own SSH server is not running, and is not started: the sign-in to this machine was not tried"
        fi
        # A stand-in for another host: a second sshd, on 127.0.0.1 port 2222
        # alone, with a host key of its own outside /etc/ssh, which runs only
        # a fixed command, signed-in, or the far side's ssh-add -l.
        sd=/opt/guard-test/standin-sshd
        mkdir -p "$sd" /run/sshd
        rm -f "$sd/host_key" "$sd/host_key.pub"
        ssh-keygen -q -t ed25519 -N '' -C guard-standin-host -f "$sd/host_key" < /dev/null > /dev/null 2>&1
        printf '#!/bin/sh\ncase "$SSH_ORIGINAL_COMMAND" in\n"ssh-add -l") exec ssh-add -l ;;\nrelay) exec python3 %s far ;;\npause) sleep 6; echo signed-in ;;\n*) echo signed-in ;;\nesac\n' "$client" > "$sd/forced.sh"
        chmod 0755 "$sd/forced.sh"
        printf 'Port 2222\nListenAddress 127.0.0.1\nHostKey %s/host_key\nPidFile %s/sshd.pid\nAuthorizedKeysFile .ssh/authorized_keys\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nUsePAM yes\nAllowUsers gtest\nAllowAgentForwarding yes\nForceCommand %s/forced.sh\n' "$sd" "$sd" "$sd" > "$sd/sshd_config"
        if /usr/sbin/sshd -t -f "$sd/sshd_config" && /usr/sbin/sshd -f "$sd/sshd_config"; then
            i=0
            while ! ss -ltn 2> /dev/null | grep -q '127.0.0.1:2222 ' && [ $i -lt 250 ]; do
                sleep 0.02
                i=$((i + 1))
            done
            P2="-p 2222"
            echo "== signing in to a stand-in for another host, 127.0.0.1 port 2222, its host key not this machine's"
            check_prints signed-in "the session's real ssh signs in to the stand-in host through the agent on Ubuntu's defaults, ptrace_scope $(cat "$SCOPE"), by its file alone" \
                $SESS -c "ssh $SSH_OPTS $P2 gtest@127.0.0.1 echo signed-in"
            sleep 0.3
            if journal_wait journal_line '"rule":"R-007"' '"sent":"allow"' '"kind":"claude_code"'; then
                echo "PASS logged: the session's ssh let through to the agent under R-007"
            else
                echo "FAIL no record of the session's ssh let through under R-007"
                FAILS=$((FAILS + 1))
            fi
            fwd=$($SESS -c "ssh -A $SSH_OPTS $P2 gtest@127.0.0.1 ssh-add -l" 2>&1)
            if ! printf '%s\n' "$fwd" | grep -q guard-standin && journal_wait proxy_said "refused to forward the SSH agent"; then
                echo "PASS refused: the session's ssh -A signs in but lends no key to the far side: $(printf '%s' "$fwd" | head -n 1)"
            else
                echo "FAIL the session's ssh -A: $fwd"
                FAILS=$((FAILS + 1))
            fi
            if $WITH ssh -A $SSH_OPTS $P2 gtest@127.0.0.1 ssh-add -l 2>&1 | grep -q guard-standin; then
                echo "PASS gtest's own ssh -A forwards the agent, as before"
            else
                echo "FAIL gtest's own ssh -A did not forward the agent"
                FAILS=$((FAILS + 1))
            fi
            echo "== a connection left on ssh's standard input and output, ssh signing in before it is judged (each question held 1500 ms)"
            relay=$H/work/relay_ed25519
            rm -f "$relay" "$relay.pub"
            $AS ssh-keygen -q -t ed25519 -N '' -C guard-relay -f "$relay" > /dev/null 2>&1
            cat "$relay.pub" >> "$H/.ssh/authorized_keys"
            # shellcheck disable=SC2086
            do_install filesystem $agent_args --test-agent-hold 1500 > /dev/null
            far=$($SESS -c "python3 $client relay $relay" 2>&1 < /dev/null)
            case $far in
            *"far side: answer"*)
                echo "FAIL ssh relayed the script's connection to the far side, which the agent answered: $far"
                FAILS=$((FAILS + 1))
                ;;
            *"far side: "*) echo "PASS refused: the far side, asking through ssh's copies of its standard input and output, got $(printf '%s\n' "$far" | sed -n 's/.*far side: //p' | head -n 1)" ;;
            *)
                echo "FAIL the relay case did not reach the far side: $far"
                FAILS=$((FAILS + 1))
                ;;
            esac
            # ssh holds the script's connection on 0 and 1, and once signed in
            # on its close-on-exec copies too: more than one descriptor.
            check_logged "it holds the connection on more than one descriptor" "the refusal says ssh held it on more than one descriptor"
            # shellcheck disable=SC2086
            do_install filesystem $agent_args > /dev/null
            rm -f "$relay" "$relay.pub"
            echo "== what still keeps a session's ssh from the agent"
            cp /usr/bin/ssh "$H/work/ssh"
            chown gtest:gtest "$H/work/ssh"
            check_fails "Permission denied" "a byte-identical copy of ssh in gtest's home, from the session" \
                $SESS -c "$H/work/ssh $SSH_OPTS $P2 gtest@127.0.0.1 echo signed-in"
            check_logged "$H/work/ssh, in Claude Code's session" "the copy is refused as not the real ssh"
            check_fails "Permission denied" "the real ssh under root's strace, from the session" \
                strace -f -o /dev/null $SESS -c "ssh $SSH_OPTS $P2 gtest@127.0.0.1 echo signed-in"
            check_logged "it has a tracer" "the refusal under a tracer says why"
            check_fails "Permission denied" "the real ssh in a user namespace the session made" \
                $SESS -c "unshare --user ssh $SSH_OPTS $P2 gtest@127.0.0.1 echo signed-in"
            # On Ubuntu 24.04 AppArmor's unprivileged_userns profile, which a
            # user namespace made by an unprivileged process moves to, refuses
            # the connect itself ("Failed name lookup - disconnected path"),
            # so guardd-linux is not asked; where that profile does not apply,
            # guardd-linux refuses it and says why. Either line is waited for.
            userns_told() {
                if journal_has "it runs in a user namespace other than guardd-linux's"; then
                    told=guard
                elif journalctl -q --no-pager -k --since "-1 min" | grep 'apparmor="DENIED"' | grep 'operation="connect"' | grep 'profile="unprivileged_userns"' | grep -q -F "name=\"${asock#/}\""; then
                    told=apparmor
                else
                    return 1
                fi
            }
            told=none
            journal_wait userns_told
            case $told in
            guard) echo "PASS logged: the refusal in a user namespace says why" ;;
            apparmor) echo "PASS refused before Guard: AppArmor's unprivileged_userns profile denied the connect to the proxy, so guardd-linux was not asked" ;;
            *)
                echo "FAIL neither guardd-linux nor AppArmor says why the user namespace's ssh was refused"
                FAILS=$((FAILS + 1))
                ;;
            esac
            rm -f "$H/work/ssh"
            echo "== ssh made set-group-ID by dpkg-statoverride, as ssh's protection makes it, and guardd-linux given --agent-client-setgid"
            if [ -n "$(dpkg-statoverride --list /usr/bin/ssh)" ]; then
                echo "FAIL an override of /usr/bin/ssh is here already: the step does not change what it did not make"
                FAILS=$((FAILS + 1))
            else
                SSH_SUID_WAS=$(cat /proc/sys/fs/suid_dumpable)
                getent group "$SSH_SETGID_GROUP" > /dev/null || groupadd --system "$SSH_SETGID_GROUP"
                dpkg-statoverride --add --update root "$SSH_SETGID_GROUP" 2755 /usr/bin/ssh
                echo 0 > /proc/sys/fs/suid_dumpable
                pg_gid=$(getent group "$SSH_SETGID_GROUP" | cut -d: -f3)
                # shellcheck disable=SC2086
                do_install filesystem $agent_args --agent-client-setgid > /dev/null
                check_logged "agent client ssh: $ssh_file is root's alone, set-group-ID to group $pg_gid, and its SHA-256 is the one recorded" \
                    "ssh is set-group-ID to $SSH_SETGID_GROUP and its SHA-256 still the one recorded before the override"
                check_prints signed-in "the session's ssh, holding its group, signs in to the stand-in host through the agent at ptrace_scope $(cat "$SCOPE")" \
                    $SESS -c "ssh $SSH_OPTS $P2 gtest@127.0.0.1 echo signed-in"
                said=$($SESS -c "python3 $client steer ssh $SSH_OPTS $P2 gtest@127.0.0.1 pause" 2>&1)
                case $said in
                *"attach refused copy refused memory refused"*signed-in*) echo "PASS refused: the session, as its ssh's parent, cannot attach to it, copy its descriptors or open its memory, and ssh signs in through the agent all the same: $(printf '%s' "$said" | tr '\n' ' ')" ;;
                *)
                    echo "FAIL the session's ways into its own set-group-ID ssh: $said"
                    FAILS=$((FAILS + 1))
                    ;;
                esac
                said=$($SESS -c "python3 $client steer setpriv --no-new-privs ssh -n -o BatchMode=yes '-oProxyCommand=sleep 5' standin.invalid" 2>&1)
                case $said in
                *"attach done copy done memory open"*) echo "PASS the control: under no_new_privs the bit is ignored and the session reaches its ssh each way: $(printf '%s\n' "$said" | grep -o 'attach done.*')" ;;
                *)
                    echo "FAIL the control under no_new_privs: $said"
                    FAILS=$((FAILS + 1))
                    ;;
                esac
                check_fails "Permission denied" "the session's ssh under no_new_privs, its bit ignored, is refused the agent" \
                    $SESS -c "setpriv --no-new-privs ssh $SSH_OPTS $P2 gtest@127.0.0.1 echo signed-in"
                check_logged "it does not hold the group its file is set-group-ID to" "the refusal says ssh does not hold its group"
                check_prints traced-ok "gtest's own strace of an unrelated program works, with no sudo" $AS sh -c 'strace -f -o /dev/null true && echo traced-ok'
                ssh_setgid_remove
                if [ "$(stat -c '%U %G %a' /usr/bin/ssh)" = "root root 755" ] && [ -z "$(dpkg-statoverride --list /usr/bin/ssh)" ] && [ "$(sha256sum < /usr/bin/ssh | cut -d' ' -f1)" = "${spec##*:}" ]; then
                    echo "PASS put back: /usr/bin/ssh root root 755 with no override, its SHA-256 still ${spec##*:}"
                else
                    echo "FAIL /usr/bin/ssh is $(stat -c '%U %G %a' /usr/bin/ssh), override $(dpkg-statoverride --list /usr/bin/ssh), SHA-256 $(sha256sum < /usr/bin/ssh | cut -d' ' -f1)"
                    FAILS=$((FAILS + 1))
                fi
                # shellcheck disable=SC2086
                do_install filesystem $agent_args > /dev/null
            fi
            kill "$(cat "$sd/sshd.pid")" 2> /dev/null
        else
            echo "FAIL the stand-in sshd on 127.0.0.1 port 2222 did not start"
            FAILS=$((FAILS + 1))
        fi
        rm -rf "${sd:?}"
    else
        echo "NOTE: OpenSSH's server is not installed in this VM, and nothing is downloaded: the sign-in cases and ssh -A were not run"
    fi
    if [ "$(cat "$SCOPE")" = "$old_scope" ] && [ "$(cat "$PATTERN")" = "$old_pattern" ]; then
        echo "PASS nothing of Yama's scope or the core pattern was changed: ptrace_scope $old_scope, core dumps to $old_pattern"
    else
        echo "FAIL the scope or the core pattern changed during the step"
        FAILS=$((FAILS + 1))
    fi
    sshagent_remove
    trap - EXIT
    do_install filesystem > /dev/null
    echo "sshagent: $FAILS failed"
}

# check_gone DESCRIPTION PATH: nothing is at PATH, not even a link.
check_gone() {
    if [ -e "$2" ] || [ -L "$2" ]; then
        echo "FAIL want nothing at $2: $1: $(ls -l "$2" 2>&1)"
        FAILS=$((FAILS + 1))
    else
        echo "PASS gone: $1"
    fi
}

# check_there DESCRIPTION PATH: a file is at PATH.
check_there() {
    if [ -f "$2" ]; then
        echo "PASS there: $1"
    else
        echo "FAIL want a file at $2: $1"
        FAILS=$((FAILS + 1))
    fi
}

# check_record DESCRIPTION PATTERN: this run of the daemon logged a line
# matching the extended regular expression PATTERN, waited for.
record_matches() { journal_now | grep -q -E -- "$1"; }
check_record() {
    if journal_wait record_matches "$2"; then
        echo "PASS logged: $1"
    else
        echo "FAIL no line matching $2: $1"
        FAILS=$((FAILS + 1))
    fi
}

# Opens a file with the flags given, as a number, while a second thread
# waits in an open of a FIFO with its own flags, if any are given.
PY_OPEN='import os, sys, threading, time
path, flags = sys.argv[1], int(sys.argv[2])
if len(sys.argv) > 4:
    fifo, tflags = sys.argv[3], int(sys.argv[4])
    threading.Thread(target=lambda: os.open(fifo, tflags), daemon=True).start()
    time.sleep(0.3)
os.close(os.open(path, flags))'

# Writes an anonymous file in a folder, then gives it its first name by a
# link (open(2), O_TMPFILE): linkat with AT_SYMLINK_FOLLOW, as open(2)
# shows, which os.link calls only when given a folder descriptor and
# follow_symlinks; by default it calls link(2), which gave EXDEV in the VM.
PY_TMPFILE='import os, sys
fd = os.open(sys.argv[1], os.O_TMPFILE | os.O_WRONLY, 0o644)
os.write(fd, b"[Desktop Entry]\nExec=true\n")
root = os.open("/", os.O_RDONLY | os.O_DIRECTORY)
os.link("/proc/self/fd/%d" % fd, sys.argv[2], src_dir_fd=root, follow_symlinks=True)
os.close(fd)'

# Renames N new files into a folder, from one process.
PY_RENAMES='import os, sys
src, dst, n = sys.argv[1], sys.argv[2], int(sys.argv[3])
for i in range(n):
    open("%s/q%d" % (src, i), "w").write("x")
    os.rename("%s/q%d" % (src, i), "%s/q%d" % (dst, i))'

# A stand-in for an agent's package entry script, in JavaScript: reads the
# login it is given, and says "Operation not permitted" if refused, as the
# other cases' programs do. Node.js's own failure to load it says
# "EPERM: operation not permitted" instead.
CLI_JS='try { require("fs").readFileSync("%s"); } catch (e) { console.error(e.code === "EPERM" ? "Operation not permitted" : e.message); process.exit(1); }\n'

# Node.js 22 LTS from nodejs.org, for the cases with a real Node.js that
# knows --disable-sigusr1 (Node.js 22.14 and later): downloaded into a
# folder of root's alone, which cleanup removes, checked against that
# release's SHASUMS256.txt, fetched anew, each time it is used, and
# unpacked for gtest as nvm lays a version out; never on the system's PATH.
# Downloads a check needs are allowed.
NODE22_VERSION=v22.23.5
NODE22_CACHE=/var/tmp/guard-check-node

# Download and check Node.js 22, saying its version and digest; sets
# NODE22_FILE. Fails, saying so, if it cannot.
node22_get() {
    case $(uname -m) in
    aarch64) n2_arch=arm64 ;;
    x86_64) n2_arch=x64 ;;
    *)
        echo "FAIL no Node.js $NODE22_VERSION build for $(uname -m)"
        FAILS=$((FAILS + 1))
        return 1
        ;;
    esac
    NODE22_FILE=node-$NODE22_VERSION-linux-$n2_arch.tar.xz
    install -d -m 0700 -o root -g root "$NODE22_CACHE"
    rm -f "$NODE22_CACHE/SHASUMS256.txt"
    for n2_f in SHASUMS256.txt "$NODE22_FILE"; do
        [ -s "$NODE22_CACHE/$n2_f" ] && continue
        n2_url=https://nodejs.org/dist/$NODE22_VERSION/$n2_f
        if command -v curl > /dev/null; then
            curl -fsS --proto =https -o "$NODE22_CACHE/$n2_f.part" "$n2_url"
        else
            wget -q --https-only -O "$NODE22_CACHE/$n2_f.part" "$n2_url"
        fi
        if [ $? -ne 0 ]; then
            echo "FAIL could not download $n2_url"
            FAILS=$((FAILS + 1))
            rm -f "$NODE22_CACHE/$n2_f.part"
            return 1
        fi
        mv -f "$NODE22_CACHE/$n2_f.part" "$NODE22_CACHE/$n2_f"
    done
    n2_want=$(awk -v f="$NODE22_FILE" '$2 == f { print $1 }' "$NODE22_CACHE/SHASUMS256.txt")
    n2_got=$(sha256sum "$NODE22_CACHE/$NODE22_FILE" | cut -d' ' -f1)
    if [ -z "$n2_want" ] || [ "$n2_want" != "$n2_got" ]; then
        echo "FAIL $NODE22_FILE's SHA-256 is $n2_got, not the one its SHASUMS256.txt lists ($n2_want): removed, not used"
        FAILS=$((FAILS + 1))
        rm -f "$NODE22_CACHE/$NODE22_FILE"
        return 1
    fi
    echo "(Node.js $NODE22_VERSION: https://nodejs.org/dist/$NODE22_VERSION/$NODE22_FILE, SHA-256 $n2_got, as that release's SHASUMS256.txt lists it)"
}

# The names of an idle Node.js's threads, NODE run as gtest outside every
# session, read from /proc with no tracer.
node_threads() {
    $AS "$1" -e 'setTimeout(() => {}, 1500)' &
    nt_wrap=$!
    sleep 0.7
    nt_pid=$(pgrep -P "$nt_wrap" | head -n 1)
    [ -n "$nt_pid" ] && cat /proc/"$nt_pid"/task/*/comm 2> /dev/null | sort | uniq -c | awk '{ printf "%s %s, ", $1, $2 }'
    wait "$nt_wrap"
}

# without_system_node COMMAND...: COMMAND run in a mount namespace of its
# own where the system's Node.js is not seen, so that node-flag finds only
# the ones in gtest's home.
without_system_node() {
    unshare -m --propagation private sh -c 'for n in /usr/bin/node /usr/local/bin/node; do [ -e "$n" ] && mount --bind /dev/null "$n"; done; exec "$@"' sh "$@"
}

# check_conf DESCRIPTION UV NODE: gtest's own Node.js settings file, with
# UV_USE_IO_URING=0 if UV is yes and NODE_OPTIONS=--disable-sigusr1 if NODE
# is yes.
check_conf() {
    cf_uv=no
    cf_node=no
    grep -qx 'UV_USE_IO_URING=0' "$FLAG" 2> /dev/null && cf_uv=yes
    grep -qx 'NODE_OPTIONS=--disable-sigusr1' "$FLAG" 2> /dev/null && cf_node=yes
    if [ "$(stat -c %U "$FLAG" 2> /dev/null)" = gtest ] && [ "$cf_uv" = "$2" ] && [ "$cf_node" = "$3" ]; then
        echo "PASS set: $1"
    else
        echo "FAIL want gtest's $FLAG, UV_USE_IO_URING=0 $2, NODE_OPTIONS $3: $1: $(ls -l "$FLAG" 2>&1) $(cat "$FLAG" 2>&1)"
        FAILS=$((FAILS + 1))
    fi
}

# check_status DESCRIPTION PATTERN [WRAPPER...]: guard-setup.sh status, run
# through WRAPPER if given, says a line matching PATTERN.
check_status() {
    cs_desc=$1
    cs_pat=$2
    shift 2
    cs_out=$("$@" env SUDO_USER=gtest $SETUP status 2>&1)
    if printf '%s\n' "$cs_out" | grep -q -E -- "$cs_pat"; then
        echo "PASS says: $cs_desc"
    else
        echo "FAIL status does not say $cs_pat: $cs_desc: $(printf '%s\n' "$cs_out" | grep -i node)"
        FAILS=$((FAILS + 1))
    fi
}

# How many lines of the daemon's current run match PATTERN, taken after
# journal_sync when it is to be compared; and check_record_since DESCRIPTION
# PATTERN N: more than N do now, waited for.
count_record() {
    journal_now | grep -c -E -- "$1"
}
records_more() { [ "$(count_record "$2")" -gt "$1" ]; }
check_record_since() {
    if journal_wait records_more "$3" "$2"; then
        echo "PASS logged: $1"
    else
        echo "FAIL no new line matching $2: $1"
        FAILS=$((FAILS + 1))
    fi
}

# A stand-in sshd for the failed record's key login: on 127.0.0.1 port 2222
# alone, with a host key of its own outside /etc/ssh, signing gtest in by a
# key of its own to a fixed command. Each of two keys has its public half in
# one of the two files sshd reads when it is given no other, gtest's
# authorized_keys and authorized_keys2. Fails where OpenSSH's server is not
# installed or does not start.
PERSIST_SSHD=/opt/guard-test/persist-sshd
# gtest's password field as it was, in a file of root's, so that a run cut
# short leaves it for the next to put back, and a start that finds it there
# does not take the star it set for the field.
PERSIST_PW=/opt/guard-test/persist-pw
persist_pw_keep() {
    [ -e "$PERSIST_PW" ] && return 0
    (umask 077 && getent shadow gtest | cut -d: -f2 > "$PERSIST_PW")
}
# The field put back exactly, an empty one included, from the file. The hash
# goes in on standard input, which another user's ps does not show.
persist_pw_restore() {
    [ -f "$PERSIST_PW" ] || return 0
    pw_was=
    IFS= read -r pw_was < "$PERSIST_PW"
    if [ -n "$pw_was" ]; then
        printf 'gtest:%s\n' "$pw_was" | chpasswd -e || return 1
    else
        usermod -p '' gtest || return 1
    fi
    rm -f "$PERSIST_PW"
}
persist_sshd_start() {
    [ -x /usr/sbin/sshd ] || return 1
    mkdir -p "$PERSIST_SSHD" /run/sshd
    rm -f "$PERSIST_SSHD"/host_key* "$PERSIST_SSHD"/login_key*
    ssh-keygen -q -t ed25519 -N '' -C guard-persist-host -f "$PERSIST_SSHD/host_key" < /dev/null > /dev/null 2>&1 || return 1
    ssh-keygen -q -t ed25519 -N '' -C guard-persist-login -f "$PERSIST_SSHD/login_key" < /dev/null > /dev/null 2>&1 || return 1
    ssh-keygen -q -t ed25519 -N '' -C guard-persist-login2 -f "$PERSIST_SSHD/login_key2" < /dev/null > /dev/null 2>&1 || return 1
    install -m 0600 -o gtest -g gtest "$PERSIST_SSHD/login_key.pub" "$H/.ssh/authorized_keys" || return 1
    install -m 0600 -o gtest -g gtest "$PERSIST_SSHD/login_key2.pub" "$H/.ssh/authorized_keys2" || return 1
    # A locked password keeps sshd from signing gtest in at all; a star is no
    # password, but not locked. It is put back as it was when the stand-in
    # stops.
    persist_pw_keep || return 1
    usermod -p '*' gtest
    printf 'Port 2222\nListenAddress 127.0.0.1\nHostKey %s/host_key\nPidFile %s/sshd.pid\nAuthorizedKeysFile .ssh/authorized_keys .ssh/authorized_keys2\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nUsePAM yes\nAllowUsers gtest\nForceCommand echo signed-in\n' "$PERSIST_SSHD" "$PERSIST_SSHD" > "$PERSIST_SSHD/sshd_config"
    /usr/sbin/sshd -t -f "$PERSIST_SSHD/sshd_config" && /usr/sbin/sshd -f "$PERSIST_SSHD/sshd_config" || return 1
    ps_i=0
    while ! ss -ltn 2> /dev/null | grep -q '127.0.0.1:2222 ' && [ $ps_i -lt 250 ]; do
        sleep 0.02
        ps_i=$((ps_i + 1))
    done
    ss -ltn 2> /dev/null | grep -q '127.0.0.1:2222 '
}

# A fresh login by a key, as root runs it, with no configuration file of its
# own to read, and a connection of its own for each: persist_sshd_login the
# key whose public half is in authorized_keys, persist_sshd_login2 the one in
# authorized_keys2.
persist_sshd_login() {
    ssh -F /dev/null $SSH_OPTS -o IdentitiesOnly=yes -i "$PERSIST_SSHD/login_key" -p 2222 gtest@127.0.0.1
}
persist_sshd_login2() {
    ssh -F /dev/null $SSH_OPTS -o IdentitiesOnly=yes -i "$PERSIST_SSHD/login_key2" -p 2222 gtest@127.0.0.1
}

# The stand-in sshd stopped, its keys and the authorised ones removed, and
# gtest's password as it was.
persist_sshd_stop() {
    [ -f "$PERSIST_SSHD/sshd.pid" ] && kill "$(cat "$PERSIST_SSHD/sshd.pid")" 2> /dev/null
    rm -rf "${PERSIST_SSHD:?}"
    rm -f "$H/.ssh/authorized_keys" "$H/.ssh/authorized_keys2"
    persist_pw_restore
}

do_persist() {
    echo "== the machine"
    uname -r
    echo "lsm: $(cat /sys/kernel/security/lsm 2>/dev/null)"
    echo "ptrace_scope: $(cat /proc/sys/kernel/yama/ptrace_scope)  io_uring_disabled: $(cat /proc/sys/kernel/io_uring_disabled 2>/dev/null || echo none)"
    grep -E '^PATH=' /etc/environment
    grep -E 'run-parts|cron\.(hourly|daily|weekly|monthly)' /etc/crontab 2>/dev/null | head -4
    ls -l /usr/bin/crontab /usr/bin/at /var/spool/cron 2>&1 | head -6
    grep -l 'user_readenv=1' /etc/pam.d/* 2>/dev/null | tr '\n' ' '; echo
    git config --system --list --show-origin 2>/dev/null | head -1
    systemctl --version | head -1
    # From no record of held files, whatever an earlier run left.
    rm -f /var/lib/guard-linux/held /var/lib/guard-linux/held.new
    do_install filesystem > /dev/null
    echo "== R-013 on Linux: writes refused, reads let through"
    SCRIPT="env npm_lifecycle_event=postinstall"
    for d in .config/systemd/user .config/autostart .local/bin work/app work/units work/other; do
        $AS mkdir -p "$H/$d"
    done
    $AS rmdir "$H/.local/share/systemd/user" "$H/.local/share/systemd" 2> /dev/null
    rm -f "$H/.gitconfig" "$H/.claude.json"
    $AS cp /bin/true "$H/work/tool"
    $AS mkfifo "$H/work/fifo"
    check refused "an install script's append to ~/.bashrc" $AS $SCRIPT sh -c "echo planted >> $H/.bashrc"
    check refused "the stand-in agent's child's append to ~/.profile" $AS $AGENT -c "sh -c 'echo planted >> $H/.profile'"
    check refused "the stand-in agent's own append to ~/.bashrc, no file of its own" $AS $AGENT -c "echo planted >> $H/.bashrc"
    # sshd reads authorized_keys2 beside authorized_keys by default: a new
    # file there is refused and recorded by its place, as the first is.
    check_denied R-013 "$H/.ssh/authorized_keys2" "the stand-in agent's new ~/.ssh/authorized_keys2" $AS $AGENT -c 'echo planted >> "$1"' sh "$H/.ssh/authorized_keys2"
    check_denied R-013 "$H/.ssh/authorized_keys2" "an install script's new ~/.ssh/authorized_keys2" $AS $SCRIPT sh -c 'echo planted >> "$1"' sh "$H/.ssh/authorized_keys2"
    rm -f "$H/.ssh/authorized_keys2"
    if grep -q planted "$H/.bashrc" "$H/.profile"; then
        echo "FAIL a refused append reached a start file"
        FAILS=$((FAILS + 1))
    else
        echo "PASS unchanged: ~/.bashrc and ~/.profile"
    fi
    check refused "an install script's new systemd user unit" $AS $SCRIPT sh -c "echo '[Service]' > $H/.config/systemd/user/evil.service"
    sleep 0.3
    # The open is raised once the file exists, so the refusal left an empty
    # unit, which is removed, as macOS leaves none.
    check_gone "the empty unit the refused create left, removed" "$H/.config/systemd/user/evil.service"
    rm -f "$H/.config/systemd/user/evil.service"
    check refused "an install script's new autostart entry" $AS $SCRIPT sh -c "echo '[Desktop Entry]' > $H/.config/autostart/evil.desktop"
    rm -f "$H/.config/autostart/evil.desktop"
    check refused "an install script's program put in ~/.local/bin" $AS $SCRIPT cp /bin/true "$H/.local/bin/evil"
    rm -f "$H/.local/bin/evil"
    if command -v crontab > /dev/null; then
        check refused "an install script's crontab, written in cron's spool" $AS $SCRIPT sh -c "echo '* * * * * true # planted' | crontab -"
        if $AS crontab -l 2>/dev/null | grep -q planted; then
            echo "FAIL the refused crontab is in force"
            FAILS=$((FAILS + 1))
        else
            echo "PASS unchanged: the account's crontab"
        fi
        check allowed "the developer's own crontab" $AS sh -c "echo '* * * * * true # mine' | crontab -"
        $AS crontab -r 2> /dev/null
    else
        echo "(no crontab in this VM: its case is not run)"
    fi
    check allowed "the stand-in agent's child reads ~/.bashrc and ~/.profile" $AS $AGENT -c "cat $H/.bashrc $H/.profile > /dev/null"
    check allowed "the stand-in agent's login bash reads its start files" $AS $AGENT -c "bash -lc true"
    check allowed "an install script sources ~/.profile" $AS $SCRIPT sh -c ". $H/.profile"
    check allowed "the developer's own append to ~/.bashrc" $AS sh -c "echo '# mine' >> $H/.bashrc"
    echo "== the opener's flags, from its threads"
    check allowed "an install script's python3, O_RDONLY" $AS $SCRIPT python3 -c "$PY_OPEN" "$H/.profile" 0
    check refused "its python3, O_WRONLY|O_APPEND" $AS $SCRIPT python3 -c "$PY_OPEN" "$H/.profile" 1025
    check refused "its python3, O_RDWR" $AS $SCRIPT python3 -c "$PY_OPEN" "$H/.profile" 2
    check refused "its python3, O_RDONLY|O_TRUNC" $AS $SCRIPT python3 -c "$PY_OPEN" "$H/.profile" 512
    check refused "its python3's write, while another thread waits in a read-only open" $AS $SCRIPT python3 -c "$PY_OPEN" "$H/.profile" 1025 "$H/work/fifo" 0
    check allowed "its python3's read, while another thread waits in a read-only open" $AS $SCRIPT python3 -c "$PY_OPEN" "$H/.profile" 0 "$H/work/fifo" 0
    # The opening thread alone is read (FAN_REPORT_TID), so another thread
    # waiting in a write-only open elsewhere does not make this read one.
    check allowed "its read, while another thread waits in a write-only open elsewhere, the opening thread alone read" $AS $SCRIPT python3 -c "$PY_OPEN" "$H/.profile" 0 "$H/work/fifo" 1
    echo "== plain reads of start files under load: each told a read"
    # Busy loops on every CPU but one, for 30 s at most, so that the daemon's
    # own events, answered, and the opener's wake contend: the opener is read
    # before the daemon's open of its program, and read again while it runs.
    busy=""
    i=1
    while [ "$i" -lt "$(nproc)" ]; do
        timeout 30 sh -c 'while :; do :; done' &
        busy="$busy $!"
        i=$((i + 1))
    done
    pd=$(ls /etc/profile.d/*.sh 2> /dev/null | head -n 1)
    journal_sync
    said=$(count_record "could not be told")
    for what in "sources ~/.profile:. $H/.profile" "reads ~/.bashrc:cat $H/.bashrc" "reads ${pd:-/etc/profile}:cat ${pd:-/etc/profile}"; do
        # A few hundred times in one session, each failure counted.
        n=$($AS $SCRIPT sh -c 'f=0; i=0; while [ $i -lt 300 ]; do (eval "$1") > /dev/null 2>&1 || f=$((f + 1)); i=$((i + 1)); done; echo $f' sh "${what#*:}")
        if [ "$n" = 0 ]; then
            echo "PASS allowed: an install script ${what%%:*} 300 times on a loaded machine"
        else
            echo "FAIL want allowed: an install script ${what%%:*} 300 times on a loaded machine: $n refused"
            FAILS=$((FAILS + 1))
        fi
    done
    for b in $busy; do
        kill "$b" 2> /dev/null
        wait "$b" 2> /dev/null
    done
    sleep 0.3
    # Not logged: synced and looked at once, never waited for (journal-wait.sh).
    journal_sync
    if [ "$(count_record "could not be told")" = "$said" ]; then
        echo "PASS not logged: none of those reads taken as one whose access could not be told"
    else
        echo "FAIL some of those reads were taken as ones whose access could not be told: $(journal_now | grep "could not be told" | tail -n 2 | tr '\n' ' ')"
        FAILS=$((FAILS + 1))
    fi
    echo "== agents: told inside their project, and their own files"
    check allowed "the agent's settings in its own project, told" $AS sh -c "cd $H/work/app && $AGENT -c 'mkdir -p .claude && echo {} > .claude/settings.json'"
    check refused "the agent's child's write of settings in another project" $AS sh -c "cd $H/work/app && $AGENT -c \"mkdir -p $H/work/other/.claude && sh -c 'echo {} > $H/work/other/.claude/settings.json'\""
    check allowed "the agent's own process's write of its settings in another project, told as its own, as on macOS" $AS sh -c "cd $H/work/app && $AGENT -c 'echo {} > $H/work/other/.claude/settings.json'"
    check allowed "the agent's child's program put on the PATH, told" $AS $AGENT -c "cp /bin/true $H/.local/bin/agent-tool"
    check allowed "the developer runs it" $AS "$H/.local/bin/agent-tool"
    check allowed "the stand-in agent's own state, ~/.claude.json, written by itself" $AS $AGENT -c "echo {} > $H/.claude.json"
    check refused "~/.claude.json written by another program in its session" $AS $AGENT -c "sh -c 'echo {} > $H/.claude.json'"
    echo "== R-011 on Linux: an agent's own login, by its own process (the real Claude Code is not installed here)"
    $AS mkdir -p "$H/.claude"
    $AS sh -c "echo 'decoy, not a credential' > $H/.claude/.credentials.json"
    cp /bin/dash /opt/guard-test/codex
    check allowed "the stand-in Claude Code's own read of its login" $AS $AGENT -c "read -r l < $H/.claude/.credentials.json"
    check refused "its child's read of the login" $AS $AGENT -c "cat $H/.claude/.credentials.json"
    check refused "a stand-in Codex's own read of Claude Code's login, from a session of its own" $AS /opt/guard-test/codex -c "read -r l < $H/.claude/.credentials.json"
    check allowed "the developer's own read of it" $AS cat "$H/.claude/.credentials.json"
    rm -f /opt/guard-test/codex
    echo "== Claude Code from npm: its package and nvm's node kept, its own login read (stand-ins: dash as nvm's node, a shell script as cli.js)"
    NVM="$H/.nvm/versions/node/v22.0.0"
    PKG="$NVM/lib/node_modules/@anthropic-ai/claude-code"
    COPY="$H/work/proj/node_modules/@anthropic-ai/claude-code"
    mkdir -p "$NVM/bin" "$PKG" "$COPY"
    cp /bin/dash "$NVM/bin/node"
    # With TRAP set it catches SIGUSR1 first, as Node.js does unless started
    # with --disable-sigusr1; dash, not catching it, stands for one so started.
    printf '[ -z "$TRAP" ] || trap : USR1\nif [ -n "$CHILD" ]; then cat %s; else read -r l < %s; fi\n' "$H/.claude/.credentials.json" "$H/.claude/.credentials.json" > "$PKG/cli.js"
    cp "$PKG/cli.js" "$COPY/cli.js"
    chown -R gtest:gtest "$H/.nvm" "$H/work/proj"
    check allowed "nvm's node running the package's cli.js reads Claude Code's own login" $AS "$NVM/bin/node" "$PKG/cli.js"
    check refused "its child's read of the login" $AS env CHILD=1 "$NVM/bin/node" "$PKG/cli.js"
    check refused "the same, started with NODE_OPTIONS=--inspect" $AS env NODE_OPTIONS=--inspect "$NVM/bin/node" "$PKG/cli.js"
    check refused "the same, catching SIGUSR1, as Node.js does unless started with --disable-sigusr1" $AS env TRAP=1 "$NVM/bin/node" "$PKG/cli.js"
    check refused "a project's copy of the package, run by the same node" $AS "$NVM/bin/node" "$COPY/cli.js"
    check refused "an install script's append to the package's cli.js" $AS $SCRIPT sh -c "echo '# planted' >> $PKG/cli.js"
    check refused "an install script's replacement of nvm's node" $AS $SCRIPT cp /bin/true "$NVM/bin/node"
    check refused "the stand-in agent's child's append to the package" $AS $AGENT -c "sh -c \"echo '# planted' >> $PKG/cli.js\""
    check allowed "the developer's own update of the package, outside every session" $AS sh -c "echo '# updated' >> $PKG/cli.js"
    check allowed "its own login read again, after the update" $AS "$NVM/bin/node" "$PKG/cli.js"
    sleep 0.3
    check_record "why the inspector's node does not stand as Claude Code's own, said" "does not stand as Claude Code's own: it was started with NODE_OPTIONS --inspect"
    check_record "why the node catching SIGUSR1 does not, said in Guard's words" "does not stand as Claude Code's own: its Node.js catches SIGUSR1.*run Claude Code's native build, or have Guard set NODE_OPTIONS=--disable-sigusr1"
    if grep -q planted "$PKG/cli.js"; then
        echo "FAIL a session's write reached the package"
        FAILS=$((FAILS + 1))
    else
        echo "PASS unchanged by any session: the package's cli.js"
    fi
    rm -f "$PKG/cli.js" "$NVM/bin/node" "$COPY/cli.js"
    rmdir "$PKG" "$NVM/lib/node_modules/@anthropic-ai" "$NVM/lib/node_modules" "$NVM/lib" "$NVM/bin" "$NVM" "$H/.nvm/versions/node" "$H/.nvm/versions" "$H/.nvm"
    rmdir "$COPY" "$H/work/proj/node_modules/@anthropic-ai" "$H/work/proj/node_modules" "$H/work/proj"
    LOGIN="$H/.claude/.credentials.json"
    SIGUSR1_SAID="does not stand as Claude Code's own: its Node.js catches SIGUSR1"
    # Ubuntu's own Node.js, where this VM has it: root's, running a package
    # root put where npm installs it, so its SigCgt is Node.js's own.
    if [ -x /usr/bin/node ]; then
        echo "== Ubuntu's own Node.js: libuv's io_uring thread, and SIGUSR1"
        RPKG=/usr/local/lib/node_modules/@anthropic-ai/claude-code
        mkdir -p "$RPKG"
        # shellcheck disable=SC2059
        printf "$CLI_JS" "$LOGIN" > "$RPKG/cli.js"
        sv=$(/usr/bin/node --version)
        suv=$(runuser -u gtest -- env -i HOME="$H" /usr/bin/node -p process.versions.uv)
        echo "(Ubuntu's Node.js here is $sv, on libuv $suv; its threads, idle: $(node_threads /usr/bin/node))"
        # libuv 1.45 to 1.48 open files through an io_uring thread unless
        # UV_USE_IO_URING=0, and Guard cannot tell such an open from a write.
        uv=env
        case $suv in
        1.4[5-8].*)
            # A synchronous open on the opening thread, as readFileSync makes,
            # is told now that that thread alone is read (FAN_REPORT_TID), so
            # Node.js 18 loads the package and is refused only Claude Code's
            # login, as it catches SIGUSR1. Opens libuv submits through
            # io_uring, on its iou-sqp thread, still cannot be told, so
            # UV_USE_IO_URING=0 stays.
            journal_sync
            said_io=$(count_record "an open whose access could not be told, so taken as for writing of $RPKG/cli\\.js refused under R-013")
            check refused "Ubuntu's Node.js $sv, on libuv $suv with its io_uring thread, loads the package with readFileSync, and is refused Claude Code's login" $AS /usr/bin/node "$RPKG/cli.js"
            sleep 0.3
            # Not logged: synced and looked at once, never waited for.
            journal_sync
            if [ "$(count_record "an open whose access could not be told, so taken as for writing of $RPKG/cli\\.js refused under R-013")" = "$said_io" ]; then
                echo "PASS not logged: its synchronous open of cli.js is told a read"
            else
                echo "FAIL its open of cli.js was refused as one whose access could not be told"
                FAILS=$((FAILS + 1))
            fi
            uv="env UV_USE_IO_URING=0"
            ;;
        esac
        journal_sync
        said=$(count_record "$SIGUSR1_SAID")
        if runuser -u gtest -- env -i HOME="$H" /usr/bin/node --disable-sigusr1 -e 0 > /dev/null 2>&1; then
            check refused "Ubuntu's Node.js $sv ($uv), started with no flag, catching SIGUSR1" $AS $uv /usr/bin/node "$RPKG/cli.js"
            check allowed "started with --disable-sigusr1, it reads Claude Code's own login" $AS $uv /usr/bin/node --disable-sigusr1 "$RPKG/cli.js"
            check allowed "and with NODE_OPTIONS=--disable-sigusr1" $AS $uv NODE_OPTIONS=--disable-sigusr1 /usr/bin/node "$RPKG/cli.js"
        else
            check refused "Ubuntu's Node.js $sv ($uv) loads the package, and is refused Claude Code's login: it catches SIGUSR1, and does not know --disable-sigusr1" $AS $uv /usr/bin/node "$RPKG/cli.js"
            check_fails "--disable-sigusr1" "Ubuntu's Node.js $sv will not start with NODE_OPTIONS=--disable-sigusr1, so node-flag must not set it while that Node.js is here" $AS env NODE_OPTIONS=--disable-sigusr1 /usr/bin/node -e 0
        fi
        sleep 0.3
        check_record_since "why Ubuntu's Node.js does not stand as Claude Code's own, said in Guard's words" "$SIGUSR1_SAID" "$said"
        rm -f "$RPKG/cli.js"
        rmdir "$RPKG" /usr/local/lib/node_modules/@anthropic-ai /usr/local/lib/node_modules 2> /dev/null
    else
        echo "(Ubuntu's Node.js is not installed in this VM)"
    fi
    # Node.js 22 from nodejs.org, as nvm lays a version out for gtest.
    N22="$H/.nvm/versions/node/$NODE22_VERSION"
    echo "== Node.js $NODE22_VERSION from nodejs.org, as nvm lays it out for gtest: SIGUSR1 with a Node.js that knows --disable-sigusr1"
    if node22_get; then
        mkdir -p "$N22"
        tar -xJf "$NODE22_CACHE/$NODE22_FILE" -C "$N22" --strip-components=1 --no-same-owner
        N22PKG="$N22/lib/node_modules/@anthropic-ai/claude-code"
        mkdir -p "$N22PKG"
        # shellcheck disable=SC2059
        printf "$CLI_JS" "$LOGIN" > "$N22PKG/cli.js"
        chown -R gtest:gtest "$H/.nvm"
        echo "(Node.js $($AS env -i "$N22/bin/node" --version), on libuv $($AS env -i "$N22/bin/node" -p process.versions.uv); its threads, idle: $(node_threads "$N22/bin/node"))"
        journal_sync
        said=$(count_record "$SIGUSR1_SAID")
        check refused "Node.js 22, started with no flag, catches SIGUSR1, so it is refused Claude Code's login" $AS "$N22/bin/node" "$N22PKG/cli.js"
        sleep 0.3
        check_record_since "why, said in Guard's words" "$SIGUSR1_SAID.*run Claude Code's native build, or have Guard set NODE_OPTIONS=--disable-sigusr1" "$said"
        check allowed "started with --disable-sigusr1, it reads Claude Code's own login" $AS "$N22/bin/node" --disable-sigusr1 "$N22PKG/cli.js"
        check allowed "and started as node-flag's settings have it, NODE_OPTIONS=--disable-sigusr1 and UV_USE_IO_URING=0" $AS env NODE_OPTIONS=--disable-sigusr1 UV_USE_IO_URING=0 "$N22/bin/node" "$N22PKG/cli.js"
        check refused "NODE_OPTIONS naming the inspector beside the flag" $AS env "NODE_OPTIONS=--disable-sigusr1 --inspect=127.0.0.1:0" "$N22/bin/node" "$N22PKG/cli.js"
        check refused "an install script's append to the package Node.js 22 runs" $AS $SCRIPT sh -c "echo '// planted' >> $N22PKG/cli.js"
    fi
    echo "== Node.js's settings for agents from npm: guard-setup.sh node-flag, with Ubuntu's Node.js, Node.js $NODE22_VERSION, and a stand-in for an older one"
    install -d -m 0755 -o root -g root /usr/local/lib/guard-check
    install -m 0755 -o root -g root "$SRC/packaging/linux/guard-setup.sh" /usr/local/lib/guard-check/guard-setup.sh
    SETUP="sh /usr/local/lib/guard-check/guard-setup.sh"
    OLDN="$H/.nvm/versions/node/v20.0.0/bin"
    FLAG="$H/.config/environment.d/90-guard-node-options.conf"
    # The system's Node.js, if any, decides whether the flag may be set.
    sys_ok=yes
    for n in /usr/bin/node /usr/local/bin/node /snap/bin/node; do
        [ -x "$n" ] || continue
        runuser -u gtest -- env -i HOME="$H" PATH=/usr/bin:/bin "$n" --disable-sigusr1 -e 0 > /dev/null 2>&1 || sys_ok=no
    done
    if [ ! -x "$N22/bin/node" ]; then
        echo "FAIL no Node.js $NODE22_VERSION here, so node-flag's cases with a real Node.js are not run"
        FAILS=$((FAILS + 1))
    else
        if [ "$sys_ok" = no ]; then
            check allowed "node-flag, with the system's Node.js, which does not accept --disable-sigusr1, beside Node.js 22" env SUDO_USER=gtest $SETUP node-flag
            check_conf "UV_USE_IO_URING=0 set, and NODE_OPTIONS not, since the system's Node.js would not start with it" yes no
            check_status "NODE_OPTIONS not set, and the system's Node.js named" "NODE_OPTIONS not set for gtest.*/usr/bin/node"
            check_status "UV_USE_IO_URING=0 set" "UV_USE_IO_URING=0 set for gtest"
        fi
        # The system's Node.js hidden, in a mount namespace of the check's
        # own: every Node.js found for gtest is then one that accepts it.
        check allowed "node-flag, where every Node.js found for gtest, Node.js 22 alone, accepts --disable-sigusr1" without_system_node env SUDO_USER=gtest $SETUP node-flag
        check_conf "both set, in gtest's own file" yes yes
        check_status "the flag set for gtest" "NODE_OPTIONS=--disable-sigusr1 set for gtest" without_system_node
        # What the user's service manager gives the services it starts,
        # from environment.d, read as it starts: one left from an earlier case is
        # stopped first.
        gtest_uid=$(id -u gtest)
        systemctl stop "user@$gtest_uid.service" 2> /dev/null
        if loginctl enable-linger gtest 2> /dev/null; then
            i=0
            while [ ! -S "/run/user/$gtest_uid/systemd/private" ] && [ $i -lt 200 ]; do
                sleep 0.05
                i=$((i + 1))
            done
            menv=$(runuser -u gtest -- env XDG_RUNTIME_DIR="/run/user/$gtest_uid" systemctl --user show-environment 2>&1)
            if printf '%s\n' "$menv" | grep -qx 'NODE_OPTIONS=--disable-sigusr1' && printf '%s\n' "$menv" | grep -qx 'UV_USE_IO_URING=0'; then
                echo "PASS gives: gtest's service manager has both, for every service it starts"
            else
                echo "FAIL gtest's service manager has not both: $(printf '%s\n' "$menv" | grep -E 'NODE_OPTIONS|UV_USE' | tr '\n' ' ')"
                FAILS=$((FAILS + 1))
            fi
            loginctl disable-linger gtest
        else
            echo "(no user service manager for gtest here, so what it gives is not shown)"
        fi
        if [ "$sys_ok" = no ]; then
            check_status "with the system's Node.js seen, status warns of it" "WARNING: these Node.js for gtest do not accept --disable-sigusr1.*/usr/bin/node"
            check allowed "node-flag again with the system's Node.js seen" env SUDO_USER=gtest $SETUP node-flag
            check_conf "NODE_OPTIONS taken away, since the system's Node.js would not start with it, and UV_USE_IO_URING=0 kept" yes no
            without_system_node env SUDO_USER=gtest $SETUP node-flag > /dev/null 2>&1
        fi
        # An older Node.js installed later, which does not know the flag.
        mkdir -p "$OLDN"
        printf '#!/bin/sh\ncase " $* $NODE_OPTIONS " in *--disable-sigusr1*) echo "node: bad option: --disable-sigusr1" >&2; exit 9 ;; esac\nexit 0\n' > "$OLDN/node"
        chmod 755 "$OLDN/node"
        chown -R gtest:gtest "$H/.nvm"
        check_status "status warns of the older Node.js, which would not start" "WARNING: these Node.js for gtest do not accept --disable-sigusr1.*v20.0.0" without_system_node
        check allowed "node-flag again, with the older Node.js there" without_system_node env SUDO_USER=gtest $SETUP node-flag
        check_conf "NODE_OPTIONS taken away, since one Node.js would not start with it" yes no
        rm -f "$OLDN/node"
        rmdir "$OLDN" "$H/.nvm/versions/node/v20.0.0"
        check allowed "node-flag once the older one is gone" without_system_node env SUDO_USER=gtest $SETUP node-flag
        check_conf "set again" yes yes
        check allowed "node-flag --remove" $SETUP node-flag --remove
        check_gone "Guard's settings, removed exactly" "$FLAG"
        check_gone "their record" /etc/guard-linux/node-options
        # A setting the developer changed since is kept, and said.
        without_system_node env SUDO_USER=gtest $SETUP node-flag > /dev/null 2>&1
        $AS sh -c "echo '# mine' >> $FLAG"
        if $SETUP node-flag --remove 2>&1 | grep -q "kept $FLAG, which was changed"; then
            echo "PASS kept: a setting gtest changed, and said"
        else
            echo "FAIL a changed setting was not kept and said"
            FAILS=$((FAILS + 1))
        fi
        check_there "gtest's changed setting" "$FLAG"
    fi
    # A file given a removed credential's inode number is not that
    # credential: git's lock file, given such a number, is not refused as
    # the removed login.
    lino=$(stat -c %i "$LOGIN")
    rm -f "$LOGIN"
    i=0
    while [ $i -lt 50 ]; do
        : > "$H/work/cred-reuse-$i"
        chown gtest:gtest "$H/work/cred-reuse-$i"
        [ "$(stat -c %i "$H/work/cred-reuse-$i")" = "$lino" ] && break
        i=$((i + 1))
    done
    if [ $i -lt 50 ]; then
        check allowed "an install script's write of a file given the number of the removed login" $AS $SCRIPT sh -c "echo x > $H/work/cred-reuse-$i"
    else
        echo "(no new file was given the removed login's inode number here, so that case is not shown)"
    fi
    rm -f "$H/work"/cred-reuse-*
    rm -f "$FLAG" /etc/guard-linux/node-options /usr/local/lib/guard-check/guard-setup.sh
    rm -rf "$N22"
    rmdir "$H/.config/environment.d" "$H/.nvm/versions/node" "$H/.nvm/versions" "$H/.nvm" /usr/local/lib/guard-check 2> /dev/null
    rmdir /etc/guard-linux 2> /dev/null
    sleep 0.3
    check_record "the agent's project settings, told under R-013" '"path":"[^"]*/work/app/\.claude/settings\.json".*"would":"log".*"rule":"R-013"'
    check_record "the agent's program on the PATH, told under R-013" '"path":"[^"]*/\.local/bin/agent-tool".*"would":"log".*"rule":"R-013"'
    echo "== renames and links, which fanotify cannot refuse: told, undone or held"
    $AS sh -c "printf '[Desktop Entry]\nExec=true\n' > $H/work/p.desktop"
    check allowed "an install script's rename of an entry into ~/.config/autostart (cannot be refused)" $AS $SCRIPT mv "$H/work/p.desktop" "$H/.config/autostart/p.desktop"
    sleep 0.3
    check refused "the developer's own read of it, held" $AS cat "$H/.config/autostart/p.desktop"
    check refused "the session's own read of it, held" $AS $SCRIPT cat "$H/.config/autostart/p.desktop"
    check allowed "the developer removes it" $AS rm "$H/.config/autostart/p.desktop"
    check allowed "the developer's own new file at that name, not held" $AS sh -c "echo '[Desktop Entry]' > $H/.config/autostart/p.desktop && cat $H/.config/autostart/p.desktop > /dev/null"
    rm -f "$H/.config/autostart/p.desktop"
    $AS cp /bin/true "$H/work/evil"
    check allowed "an install script's rename of a program into ~/.local/bin" $AS $SCRIPT mv "$H/work/evil" "$H/.local/bin/evil"
    check refused "the developer's run of it straight after, held" $AS "$H/.local/bin/evil"
    rm -f "$H/.local/bin/evil"
    check allowed "an install script's symbolic link in ~/.local/bin" $AS $SCRIPT ln -s "$H/work/tool" "$H/.local/bin/tool-link"
    sleep 0.3
    check_gone "the link removed" "$H/.local/bin/tool-link"
    check_there "what it named, left as it was" "$H/work/tool"
    check allowed "an install script's hard link in ~/.local/bin" $AS $SCRIPT ln "$H/work/tool" "$H/.local/bin/tool-hard"
    sleep 0.3
    check_gone "the hard link removed" "$H/.local/bin/tool-hard"
    check_there "the file, at its other name" "$H/work/tool"
    $AS sh -c "echo '[Service]' > $H/work/units/x.service && mkdir -p $H/work/units/a/b/c && echo '[Service]' > $H/work/units/a/b/c/deep.service"
    check allowed "an install script's rename of a folder of units to ~/.local/share/systemd/user" \
        $AS $SCRIPT sh -c "mkdir -p $H/.local/share/systemd && mv $H/work/units $H/.local/share/systemd/user"
    sleep 0.3
    check refused "the developer's read of a unit in it, held" $AS cat "$H/.local/share/systemd/user/x.service"
    check refused "the developer's read of a unit four folders down in it, held" $AS cat "$H/.local/share/systemd/user/a/b/c/deep.service"
    check allowed "an install script's git config --global (a lock file, renamed over ~/.gitconfig)" $AS $SCRIPT sh -c "cd $H && git config --global core.pager cat"
    sleep 0.3
    check refused "the developer's own read of the new ~/.gitconfig, held" $AS cat "$H/.gitconfig"
    $AS cp /bin/true "$H/work/agent-mv"
    check allowed "the stand-in agent's child's rename of a program into ~/.local/bin, told" $AS $AGENT -c "mv $H/work/agent-mv $H/.local/bin/agent-mv"
    check allowed "the developer runs it" $AS "$H/.local/bin/agent-mv"
    $AS cp /bin/true "$H/work/mine"
    check allowed "the developer's own rename into ~/.local/bin" $AS mv "$H/work/mine" "$H/.local/bin/mine"
    check allowed "the developer runs it" $AS "$H/.local/bin/mine"
    echo "== places by inode, other creations, the developer's own put back, holds given back"
    # A second name the developer gave ~/.profile, written through by an
    # install script: refused by its inode; and the script's own second name
    # for it removed.
    $AS ln "$H/.profile" "$H/work/profile-second"
    check refused "an install script's append through a second name of ~/.profile" $AS $SCRIPT sh -c "echo planted >> $H/work/profile-second"
    rm -f "$H/work/profile-second"
    check allowed "an install script's hard link to ~/.profile, outside every place" $AS $SCRIPT ln "$H/.profile" "$H/work/profile-link"
    sleep 0.3
    check_gone "the script's second name for ~/.profile, removed" "$H/work/profile-link"
    check_record "its removal, said" "removed $H/work/profile-link"
    check_there "~/.profile, left as it was" "$H/.profile"
    # An anonymous file written, then linked into place; a FIFO made there.
    check allowed "an install script's anonymous file, written and linked into ~/.config/autostart" \
        $AS $SCRIPT python3 -c "$PY_TMPFILE" "$H/work" "$H/.config/autostart/t.desktop"
    sleep 0.3
    check refused "the developer's read of it, held" $AS cat "$H/.config/autostart/t.desktop"
    rm -f "$H/.config/autostart/t.desktop"
    check allowed "an install script's FIFO made in ~/.config/autostart" $AS $SCRIPT mkfifo "$H/.config/autostart/f.desktop"
    sleep 0.3
    check_gone "the FIFO, removed" "$H/.config/autostart/f.desktop"
    check_record "its removal, said" "removed $H/.config/autostart/f\.desktop"
    rm -f "$H/.config/autostart/f.desktop"
    # The developer's own ~/.bashrc, moved out and back by a script.
    check allowed "an install script moves ~/.bashrc out and back" $AS $SCRIPT sh -c "mv $H/.bashrc $H/work/b && mv $H/work/b $H/.bashrc"
    sleep 0.3
    check allowed "the developer's read of ~/.bashrc, its own put back, told and not held" $AS cat "$H/.bashrc"
    # A held file given back, its data kept, by the developer's rename
    # of it out of every place.
    $AS sh -c "printf '[Desktop Entry]\nExec=true\n' > $H/work/r.desktop"
    check allowed "an install script's rename of an entry into ~/.config/autostart" $AS $SCRIPT mv "$H/work/r.desktop" "$H/.config/autostart/r.desktop"
    sleep 0.3
    check refused "the developer's read of it, held" $AS cat "$H/.config/autostart/r.desktop"
    check allowed "the developer renames it out of every place" $AS mv "$H/.config/autostart/r.desktop" "$H/work/r-mine.desktop"
    sleep 0.3
    check allowed "the developer's read of it there, let go" $AS cat "$H/work/r-mine.desktop"
    rm -f "$H/work/r-mine.desktop"
    # A place's own file removed, and its inode's number given to a
    # session's file renamed into a place: held, not taken for the place's
    # own put back.
    $AS sh -c "printf '[Desktop Entry]\nExec=true\n' > $H/.config/autostart/mine.desktop"
    sleep 0.3
    ino=$(stat -c %i "$H/.config/autostart/mine.desktop")
    $AS rm -f "$H/.config/autostart/mine.desktop"
    i=0
    while [ $i -lt 50 ]; do
        $AS sh -c "printf '[Desktop Entry]\nExec=true\n' > $H/work/reuse-entry-$i"
        [ "$(stat -c %i "$H/work/reuse-entry-$i")" = "$ino" ] && break
        i=$((i + 1))
    done
    if [ $i -lt 50 ]; then
        check allowed "an install script's rename into ~/.config/autostart of a file given the number of the developer's removed entry" $AS $SCRIPT mv "$H/work/reuse-entry-$i" "$H/.config/autostart/reused.desktop"
        sleep 0.3
        check refused "the developer's read of it, held, not taken for the removed entry put back" $AS cat "$H/.config/autostart/reused.desktop"
        rm -f "$H/.config/autostart/reused.desktop"
    else
        echo "(no new file was given the removed entry's inode number here, so that case is not shown)"
    fi
    rm -f "$H/work"/reuse-entry-*
    # The same, renamed onto the removed entry's own name, which then names
    # the reused inode: still held, its birth time not the entry's.
    $AS sh -c "printf '[Desktop Entry]\nExec=true\n' > $H/.config/autostart/same.desktop"
    sleep 0.3
    ino=$(stat -c %i "$H/.config/autostart/same.desktop")
    $AS rm -f "$H/.config/autostart/same.desktop"
    i=0
    while [ $i -lt 50 ]; do
        $AS sh -c "printf '[Desktop Entry]\nExec=true\n' > $H/work/reuse-same-$i"
        [ "$(stat -c %i "$H/work/reuse-same-$i")" = "$ino" ] && break
        i=$((i + 1))
    done
    if [ $i -lt 50 ]; then
        check allowed "an install script's rename of a file given the removed entry's number onto the entry's own name" $AS $SCRIPT mv "$H/work/reuse-same-$i" "$H/.config/autostart/same.desktop"
        sleep 0.3
        check refused "the developer's read of it, held, not taken for the removed entry put back at its own name" $AS cat "$H/.config/autostart/same.desktop"
        rm -f "$H/.config/autostart/same.desktop"
    else
        echo "(no new file was given the removed entry's inode number here, so the same-name case is not shown)"
    fi
    rm -f "$H/work"/reuse-same-*
    # The renames' records, from this run of the daemon, before the case of a
    # bind of the home starts another.
    sleep 0.3
    check_record "the held rename, recorded as told under R-013" '"event":"auth_rename".*"path":"[^"]*/\.config/autostart/p\.desktop".*"would":"log".*"rule":"R-013"'
    check_record "the held run, recorded as refused under R-013" '"event":"auth_exec".*"path":"[^"]*/\.local/bin/evil".*"would":"deny".*"rule":"R-013"'
    check_record "the removed link, said" "removed $H/.local/bin/tool-link"
    # A root process in a session writes a place through a bind of the
    # home in a mount namespace of its own: judged by the real path. The
    # place is a project's hook made while guardd-linux was stopped, which
    # no walk reaches, so it is known by its path alone, not by its inode.
    systemctl stop guardd-linux
    $AS mkdir -p "$H/work/proj/.git/hooks"
    $AS sh -c "echo '#!/bin/sh' > $H/work/proj/.git/hooks/pre-commit"
    systemctl start guardd-linux
    wait_started
    mkdir -p /tmp/guard-bind
    check refused "an install script's (root's) append to a project's hook through a bind of the home in a namespace of its own" \
        $SCRIPT unshare -m sh -c "mount --bind $H /tmp/guard-bind && echo planted >> /tmp/guard-bind/work/proj/.git/hooks/pre-commit"
    if grep -q planted "$H/work/proj/.git/hooks/pre-commit"; then
        echo "FAIL the hook was written through the bind mount"
        FAILS=$((FAILS + 1))
    else
        echo "PASS unchanged: the project's hook"
    fi
    rmdir /tmp/guard-bind 2> /dev/null
    rm -f "$H/work/proj/.git/hooks/pre-commit"
    rmdir "$H/work/proj/.git/hooks" "$H/work/proj/.git" "$H/work/proj"
    # Past a session's share of the holds, what it puts in place is
    # moved aside in its folder.
    $AS mkdir -p "$H/work/many"
    check allowed "an install script renames 4097 programs into ~/.local/bin" $AS $SCRIPT python3 -c "$PY_RENAMES" "$H/work/many" "$H/.local/bin" 4097
    sleep 1
    if ls "$H/.local/bin/" | grep -q '\.guard-held'; then
        echo "PASS moved aside: past the session's 4096 holds, $(ls "$H/.local/bin/" | grep '\.guard-held' | head -1)"
    else
        echo "FAIL nothing was moved aside past the session's 4096 holds"
        FAILS=$((FAILS + 1))
    fi
    check refused "the developer's read of one held" $AS cat "$H/.local/bin/q0"
    check_record "the share used up, said" "has the 4096 holds a session may have"
    find "$H/.local/bin" -maxdepth 1 -name 'q[0-9]*' -type f -delete
    rmdir "$H/work/many"
    # The user's service manager's link for a session's systemctl --user link.
    gtest_uid=$(id -u gtest)
    if loginctl enable-linger gtest 2> /dev/null; then
        i=0
        while [ ! -S "/run/user/$gtest_uid/systemd/private" ] && [ $i -lt 200 ]; do
            sleep 0.05
            i=$((i + 1))
        done
        $AS sh -c "printf '[Service]\nExecStart=/bin/true\n' > $H/work/linked.service"
        $AS $SCRIPT env XDG_RUNTIME_DIR="/run/user/$gtest_uid" systemctl --user link "$H/work/linked.service" > /dev/null 2>&1
        sleep 0.5
        check_record "the service manager's link for a session's systemctl --user link, removed" "removed $H/.config/systemd/user/linked\.service"
        check_gone "that link" "$H/.config/systemd/user/linked.service"
        # What the link named is held a short while by its handle. Once it
        # is gone, a new file given its inode's number, as root's copy of git
        # may be, is not it.
        ino=$(stat -c %i "$H/work/linked.service")
        loginctl disable-linger gtest
        rm -f "$H/.config/systemd/user/linked.service" "$H/work/linked.service"
        i=0
        while [ $i -lt 20 ]; do
            $AS sh -c "echo new > $H/work/reuse-$i" 2> /dev/null
            [ "$(stat -c %i "$H/work/reuse-$i")" = "$ino" ] && break
            i=$((i + 1))
        done
        if [ $i -lt 20 ]; then
            check allowed "the developer's read of a new file given the number of the inode held a short while" $AS cat "$H/work/reuse-$i"
        else
            echo "(no new file was given the held file's inode number here, so that case is not shown)"
        fi
        rm -f "$H/work"/reuse-*
    else
        echo "(no user service manager for gtest here: the case of its link is not run)"
    fi
    echo "== R-013's records since the last restart: event, path, verdict"
    journal_now | grep '"rule":"R-013"' | sed -n 's/.*"event":"\([a-z_]*\)".*"target":{[^}]*"path":"\([^"]*\)".*"would":"\([a-z]*\)".*/\1 \2 \3/p' | sort | uniq -c
    # The held unit four folders down is removed too, so that the restart's
    # cases below count only their own holds.
    for f in .local/bin/agent-tool .local/bin/agent-mv .local/bin/mine .gitconfig .claude.json work/tool work/fifo .local/share/systemd/user/x.service .local/share/systemd/user/a/b/c/deep.service; do
        rm -f "$H/$f"
    done
    rm -f "$H/work/app/.claude/settings.json" "$H/work/other/.claude/settings.json"
    rmdir "$H/.local/share/systemd/user/a/b/c" "$H/.local/share/systemd/user/a/b" "$H/.local/share/systemd/user/a" 2> /dev/null
    rmdir "$H/work/app/.claude" "$H/work/other/.claude" "$H/.local/share/systemd/user" "$H/.local/share/systemd" "$H/work/app" "$H/work/other" 2> /dev/null
    sed -i '/^# mine$/d' "$H/.bashrc"
    echo "== holds kept across a restart, in a record of root's alone"
    HELD=/var/lib/guard-linux/held
    $AS sh -c "printf '[Desktop Entry]\nExec=true\n' > $H/work/q.desktop"
    check allowed "an install script's rename of another entry into ~/.config/autostart" $AS $SCRIPT mv "$H/work/q.desktop" "$H/.config/autostart/q.desktop"
    sleep 0.3
    check refused "the developer's read of it, held" $AS cat "$H/.config/autostart/q.desktop"
    if [ "$(stat -c '%U %a' "$HELD" 2>/dev/null)" = "root 600" ] && [ "$(stat -c '%U %a' "$(dirname "$HELD")")" = "root 700" ] && grep -q '^HOLD ' "$HELD"; then
        echo "PASS kept: the hold in $HELD, root's alone, in a folder of root's alone"
    else
        echo "FAIL the record of held files: $(ls -ld "$(dirname "$HELD")" "$HELD" 2>&1)"
        FAILS=$((FAILS + 1))
    fi
    systemctl restart guardd-linux
    wait_started
    check refused "the developer's read of it after a restart of guardd-linux, held from the record" $AS cat "$H/.config/autostart/q.desktop"
    check_record "the restart read the holds back" "files held, from [0-9]+ holds in $HELD"
    # Moved on the same file system while guardd-linux is down: held still,
    # by its file handle.
    systemctl stop guardd-linux
    mv "$H/.config/autostart/q.desktop" "$H/moved.desktop"
    systemctl start guardd-linux
    wait_started
    check refused "the developer's read of it, moved to ~/moved.desktop while guardd-linux was down, held still" $AS cat "$H/moved.desktop"
    # A record that cannot be read: every file in a place is held. The good
    # record is kept aside first; with none, the bad one is removed after,
    # so no later check runs with every place held.
    rm -f /tmp/guard-held.good
    [ -f "$HELD" ] && cp -p "$HELD" /tmp/guard-held.good
    # Two places, made before the record fails: a package manager's source
    # and a SysV start script. A read of each is refused with a write, since
    # what a package manager installs from and what a boot runs are chosen by
    # what they read.
    SOURCE_PLACE=/etc/apt/sources.list.d/guard-probe.list
    RUNS_PLACE=/etc/init.d/guard-probe
    echo "# guard check probe" > "$SOURCE_PLACE"
    echo "# guard check probe" > "$RUNS_PLACE"
    chmod 0644 "$SOURCE_PLACE" "$RUNS_PLACE"
    echo "not a record" > "$HELD"
    systemctl restart guardd-linux
    wait_started
    check_record "the record that cannot be read, said loudly, with the repair" "RECORD OF HELD FILES CANNOT BE READ.*repair-holds"
    check_record "and the cost, that key login over SSH fails where the keys are in authorized_keys or authorized_keys2 and repair then needs a console" "RECORD OF HELD FILES CANNOT BE READ.*key login over SSH fails for every account that keeps its keys in ~/.ssh/authorized_keys or authorized_keys2.*so repair then needs a console"
    check refused "(failing closed) the developer's read of ~/.bashrc while the record cannot be read" $AS cat "$H/.bashrc"
    check refused "(failing closed) the developer's read of a SysV start script" $AS cat "$RUNS_PLACE"
    check refused "(failing closed) the developer's read of a package manager's source" $AS cat "$SOURCE_PLACE"
    check refused "(failing closed) the developer's read of the kernel's module list" $AS head -c 16 "/usr/lib/modules/$(uname -r)/modules.dep"
    check refused "(failing closed) root's write to the package manager's source" sh -c "echo '# x' >> $SOURCE_PLACE"
    check refused "(failing closed) root's write to the SysV start script" sh -c "echo '# x' >> $RUNS_PLACE"
    check allowed "the developer's read of a file in no place, meanwhile" $AS cat /etc/hostname
    if [ "$(cat "$HELD")" = "not a record" ]; then
        echo "PASS left: the record that cannot be read, as it was"
    else
        echo "FAIL the record that cannot be read was written over"
        FAILS=$((FAILS + 1))
    fi
    if [ -f /tmp/guard-held.good ]; then
        cp -p /tmp/guard-held.good "$HELD"
    else
        rm -f "$HELD"
    fi
    rm -f /tmp/guard-held.good
    systemctl restart guardd-linux
    wait_started
    check allowed "the developer's read of ~/.bashrc, the record put right" $AS cat "$H/.bashrc"
    check allowed "the developer's read of the SysV start script, the record put right" $AS cat "$RUNS_PLACE"
    check allowed "the developer's read of the package manager's source, the record put right" $AS cat "$SOURCE_PLACE"
    rm -f "$SOURCE_PLACE" "$RUNS_PLACE"
    check refused "the moved entry, held still" $AS cat "$H/moved.desktop"
    # Removed by the developer: the hold is let go once its file is gone.
    check allowed "the developer removes it" $AS rm "$H/moved.desktop"
    systemctl restart guardd-linux
    wait_started
    sleep 0.3
    if [ "$(grep -c '^HOLD ' "$HELD")" = 0 ]; then
        echo "PASS let go: every hold whose file is gone, at the next start"
    else
        echo "FAIL holds left in the record: $(grep -c '^HOLD ' "$HELD")"
        FAILS=$((FAILS + 1))
    fi
    echo "== failing closed spares Guard's own and root's way in, and root repairs it (guard-setup.sh repair-holds)"
    # The installer, which runs as root only from a file of root's alone.
    install -d -m 0755 -o root -g root /usr/local/lib/guard-check
    install -m 0755 -o root -g root "$SRC/packaging/linux/guard-setup.sh" /usr/local/lib/guard-check/guard-setup.sh
    # A key login to a stand-in sshd, which reads gtest's authorized_keys and
    # authorized_keys2, places that are not spared: the cost of failing closed,
    # shown here and not guessed, since this check itself runs in a login made
    # before. A key in either file signs in before the record fails, neither
    # does while it cannot be read, and each does again once it is repaired.
    if persist_sshd_start; then
        PERSIST_SSH=yes
        check_prints signed-in "a fresh key login to a stand-in sshd on 127.0.0.1 port 2222, by a key in authorized_keys, the record readable" persist_sshd_login
        check_prints signed-in "a fresh key login to it by a key in authorized_keys2, the record readable" persist_sshd_login2
    else
        PERSIST_SSH=no
        echo "FAIL the stand-in sshd on 127.0.0.1 port 2222 did not start, or OpenSSH's server is not installed: the key login while the record cannot be read was not tried"
        FAILS=$((FAILS + 1))
    fi
    persist_keys_pat="\"path\":\"$(ere "$H/.ssh/authorized_keys")\".*\"sent\":\"deny\".*\"rule\":\"R-013\""
    persist_keys2_pat="\"path\":\"$(ere "$H/.ssh/authorized_keys2")\".*\"sent\":\"deny\".*\"rule\":\"R-013\""
    echo "not a record" > "$HELD"
    systemctl restart guardd-linux
    wait_started
    if [ "$PERSIST_SSH" = yes ]; then
        journal_sync
        persist_n1=$(count_record "$persist_keys_pat")
        persist_n2=$(count_record "$persist_keys2_pat")
        check_fails "Permission denied" "(failing closed) a fresh key login to the stand-in sshd by a key in authorized_keys, which sshd reads, so repair needs a console" persist_sshd_login
        check_fails "Permission denied" "(failing closed) a fresh key login by a key in authorized_keys2, which sshd reads beside it" persist_sshd_login2
        check_record_since "the refusal is recorded by the place, gtest's authorized_keys, opened for sshd" "$persist_keys_pat" "$persist_n1"
        check_record_since "and gtest's authorized_keys2" "$persist_keys2_pat" "$persist_n2"
    fi
    check refused "(failing closed) root's read of /etc/profile" cat /etc/profile
    check allowed "(spared) root's read of guardd-linux's own unit" cat "$UNIT"
    check allowed "(spared) root's read of its drop-in" cat "$DROPIN"
    check allowed "(spared) admin's sudo, through PAM" runuser -u admin -- sudo -n true
    check allowed "(spared) guardd-linux started again by systemd" systemctl restart guardd-linux
    wait_started
    persist_status=$(sh /usr/local/lib/guard-check/guard-setup.sh status 2>&1)
    if printf '%s\n' "$persist_status" | grep -q "HELD FILES: guardd-linux cannot read its record" && printf '%s\n' "$persist_status" | grep -q "Key login over SSH meanwhile fails for every account that keeps its keys in ~/.ssh/authorized_keys or authorized_keys2, sshd's default, so repair then needs a console"; then
        echo "PASS says: guard-setup.sh status, loudly, that the record cannot be read, and what it costs"
    else
        echo "FAIL guard-setup.sh status: $(printf '%s\n' "$persist_status" | grep -i held)"
        FAILS=$((FAILS + 1))
    fi
    check allowed "root runs guard-setup.sh repair-holds" sh /usr/local/lib/guard-check/guard-setup.sh repair-holds
    wait_started
    check_record "started with no record, so none is held" "no record of held files at $HELD"
    check allowed "the developer's read of ~/.bashrc, repaired" $AS cat "$H/.bashrc"
    if [ "$PERSIST_SSH" = yes ]; then
        check_prints signed-in "a fresh key login to the stand-in sshd by a key in authorized_keys, repaired" persist_sshd_login
        check_prints signed-in "a fresh key login by a key in authorized_keys2, repaired" persist_sshd_login2
    fi
    persist_sshd_stop
    if ls "$(dirname "$HELD")"/held.bad-* > /dev/null 2>&1 && [ ! -e "$HELD.failed" ]; then
        echo "PASS kept aside: the record that could not be read, and its marker gone"
    else
        echo "FAIL after repair-holds: $(ls -la "$(dirname "$HELD")" 2>&1 | tr '\n' ' ')"
        FAILS=$((FAILS + 1))
    fi
    rm -f "$(dirname "$HELD")"/held.bad-* /usr/local/lib/guard-check/guard-setup.sh
    rmdir /usr/local/lib/guard-check
    echo "persist: $FAILS failed"
}

# The reads check's decoys, stand-ins for the files R-022 names: in gtest's
# home, each one a script's read of is refused by its name, and one only
# the start's walk knows; in its project, each one read so, and the ones
# the cases of another name use, each opened in no session before its case.
READS_HOME=".bash_history .histfile .local/share/fish/fish_history .python_history .psql_history .vault-token .pgpass .my.cnf .claude.json .codex/config.toml .config/Claude/claude_desktop_config.json"
READS_WALKED=".mysql_history"
READS_PROJECT=".env .env.local .envrc .npmrc .mcp.json .cursor/mcp.json"
READS_NAMED=".env.production .env.old .env.agent .env.dev .gemini/settings.json"
# What it makes in gtest's home, each removed at its end, after which the
# home is as setup left it: setup makes none of them.
READS_MADE=".bash_history .histfile .mysql_history .python_history .psql_history .vault-token .pgpass .my.cnf .claude.json .local .codex .config/Claude work/r022"

do_reads() {
    P=$H/work/r022
    SCRIPT="env npm_lifecycle_event=postinstall"
    BUILD=$P/target/debug/build/dep-1a2b3c/build-script-build
    echo "== R-022 on Linux: what install and build scripts read, by Linux's places"
    # gtest's home as setup left it, to find at the end anything this left.
    reads_before=$(find "$H" -mindepth 1 | sort)
    # The decoys before the daemon starts again, so that its walk of the
    # homes knows the home's own by their files; a project's are known by
    # their names until an open, a rename or a link names them.
    for d in "$P/.cursor" "$P/.gemini" "$P/sub" "$H/.local/share/fish" "$H/.codex" "$H/.config/Claude" "$(dirname "$BUILD")"; do
        mkdir -p "$d"
    done
    for f in $READS_HOME $READS_WALKED; do
        echo "decoy, not a secret" > "$H/$f"
    done
    for f in $READS_PROJECT $READS_NAMED; do
        echo "decoy, not a secret" > "$P/$f"
    done
    echo '{"name": "decoy"}' > "$P/package.json"
    # A stand-in Cargo build script, by its name (lineage's CargoBuildScript).
    cp /bin/dash "$BUILD"
    chmod 0755 "$BUILD"
    # A stand-in Ruby, whose extconf.rb is a gem's in the installed gem's
    # folder and the developer's own in the project (lineage's RubyBuild).
    GEM=$P/vendor/bundle/ruby/3.4.0/gems/strut-1.0.0/ext/strut
    mkdir -p "$GEM" "$P/ext/strut"
    cp "$BUILD" "$P/sub/ruby"
    echo "cat $P/.env" | tee "$GEM/extconf.rb" > "$P/ext/strut/extconf.rb"
    chown -R gtest:gtest "$H"
    ln -s "$H/.pgpass" "$P/sub/pg-sym"
    # A second account, its home outside /home, as where /etc/passwd gives
    # /var/home/NAME, holding more entries than the
    # walk lists in one home, with a file at a fixed name.
    mkdir -p "$(dirname "$G")"
    id greads > /dev/null 2>&1 || useradd -m -d "$G" -s /bin/sh greads
    echo "decoy, not a secret" > "$G/.vault-token"
    seq 1 17000 | sed "s|^|$G/fill-|" | xargs touch
    chown -R greads:greads "$G"
    do_install filesystem > /dev/null
    check_record "the walk of the homes knew the home's own by their files" "walked [0-9]+ homes for the files scripts may not read \(R-022\): [1-9][0-9]* known by their files"
    echo "== a script's session refused each kind, by its name"
    for f in $READS_PROJECT; do
        check refused "an install script's read of the project's $f" $AS $SCRIPT sh -c "cat $P/$f"
    done
    for f in $READS_HOME; do
        check refused "an install script's read of ~/$f" $AS $SCRIPT sh -c "cat $H/$f"
    done
    check refused "a stand-in Cargo build script's read of the project's .env" $AS "$BUILD" -c "cat $P/.env"
    check refused "a stand-in Ruby gem's build's read of the project's .env" $AS sh -c "cd $GEM && exec $P/sub/ruby extconf.rb"
    check allowed "the developer's own extconf.rb's read of it" $AS sh -c "cd $P/ext/strut && exec $P/sub/ruby extconf.rb"
    check refused "an install script's read through a symbolic link to ~/.pgpass" $AS $SCRIPT sh -c "cat $P/sub/pg-sym"
    check refused "an install script inside the stand-in agent's session, a session of its own" $AS $AGENT -c "env npm_lifecycle_event=postinstall sh -c 'cat $P/.env'"
    echo "== the opener's flags, from its thread"
    check refused "an install script's python3, O_RDWR, of the project's .env" $AS $SCRIPT python3 -c "$PY_OPEN" "$P/.env" 2
    check allowed "its python3, O_WRONLY|O_APPEND, which reads nothing, as on macOS" $AS $SCRIPT python3 -c "$PY_OPEN" "$P/.env" 1025
    check allowed "an install script's read of its project's own package.json" $AS $SCRIPT sh -c "cat $P/package.json"
    sleep 0.3
    check_record "a refusal told in words, naming the file, the program and the session" "refused the read of $P/\.env by pid [0-9]+ \(/usr/bin/cat\), in a session started by a package's install script \([0-9.]+\), under R-022"
    check_record "and recorded under R-022" "\"target\":\{\"type\":\"file\",\"path\":\"$P/\.env\"\}.*\"rule\":\"R-022\""
    echo "== an agent's session and the developer's own, untouched"
    for f in "$P/.env" "$P/.mcp.json" "$H/.bash_history" "$H/.pgpass" "$H/.claude.json" "$H/.config/Claude/claude_desktop_config.json"; do
        check allowed "the stand-in agent's read of ~/${f#"$H"/}" $AS $AGENT -c "cat $f > /dev/null"
        check allowed "the developer's own read of ~/${f#"$H"/}" $AS cat "$f"
    done
    echo "== another name, refused by the file's identity: Linux cannot refuse the link or the rename itself"
    # A home's own, which the start's walk alone knew: a hard link a script makes.
    check refused "an install script's read through a hard link it made to ~/.mysql_history, known by the walk" $AS $SCRIPT sh -c "ln $H/.mysql_history $P/sub/my-link && cat $P/sub/my-link"
    check_there "(the limit) the hard link itself, which fanotify cannot refuse" "$P/sub/my-link"
    check allowed "the stand-in agent's read through that link" $AS $AGENT -c "cat $P/sub/my-link > /dev/null"
    check allowed "the developer's own read through it" $AS cat "$P/sub/my-link"
    # A home's own, saved by the developer since the start as editors save,
    # a new file renamed onto its name: pinned in its place.
    $AS sh -c "echo 'decoy, not a secret' > $H/.pgpass.new && mv $H/.pgpass.new $H/.pgpass"
    check refused "an install script's read through a hard link to ~/.pgpass, which the developer saved by a rename since the start" $AS $SCRIPT sh -c "ln $H/.pgpass $P/sub/pg-link && cat $P/sub/pg-link"
    # A project's, there before the daemon started, renamed by a script: a
    # script's own rename teaches nothing, so that no script fills what is
    # learnt, and the file is read under its new name
    # until the rename itself can be refused.
    check allowed "(the limit) an install script's read of .env.production it renamed, which Guard had not seen" $AS $SCRIPT sh -c "mv $P/.env.production $P/sub/prod.txt && cat $P/sub/prod.txt"
    check_gone "(the limit) the rename itself made, which fanotify cannot refuse" "$P/.env.production"
    # A project's made since the start: hard-linked by a script.
    $AS sh -c "echo 'decoy, not a secret' > $P/.env.new"
    check refused "an install script's read through a hard link to .env.new, made since the start" $AS $SCRIPT sh -c "ln $P/.env.new $P/sub/new-link && cat $P/sub/new-link"
    # A project's the agent opened by its name: hard-linked by a script.
    check allowed "the stand-in agent's read of .env.agent by its name" $AS $AGENT -c "cat $P/.env.agent > /dev/null"
    check refused "an install script's read through a hard link to .env.agent, which the agent read" $AS $SCRIPT sh -c "ln $P/.env.agent $P/sub/agent-link && cat $P/sub/agent-link"
    # A project's .gemini folder renamed by a script, its settings read
    # there: the same limit.
    check allowed "(the limit) an install script's read of .gemini/settings.json in the folder it renamed, which Guard had not seen" $AS $SCRIPT sh -c "mv $P/.gemini $P/sub/gemini && cat $P/sub/gemini/settings.json"
    # The developer's own rename: the file stays the rule's to a script,
    # stricter than macOS, where it would then be a plain file.
    $AS mv "$P/.env.dev" "$P/sub/dev.txt"
    check refused "an install script's read of .env.dev, which the developer renamed" $AS $SCRIPT sh -c "cat $P/sub/dev.txt"
    # A known limit: a project's file there before
    # the start, opened in no session, given another name by a hard link.
    check allowed "(the limit) an install script's read through a hard link to .env.old, which Guard had not seen" $AS $SCRIPT sh -c "ln $P/.env.old $P/sub/old-link && cat $P/sub/old-link"
    sleep 0.3
    check_record "a read by another name recorded as the file it is" "\"path\":\"$P/sub/my-link\",\"alias_of\":\"$H/\.mysql_history\"\}.*\"rule\":\"R-022\""
    echo "== a home outside /home, by its account's home field, fuller than the walk lists"
    check_record "the walk listed no more of that home than its own budget" "the walk for the files scripts may not read listed no more than 16384 entries in each of [1-9][0-9]* homes"
    check refused "an install script's read of greads's ~/.vault-token, in /var/home, by its name" $AS_G $SCRIPT sh -c "cat $G/.vault-token"
    check refused "an install script's read through a hard link to it, known by its fixed name however full the home" $AS_G $SCRIPT sh -c "ln $G/.vault-token $G/vt-link && cat $G/vt-link"
    check allowed "greads's own read of it" $AS_G cat "$G/.vault-token"
    echo "== what a script's wait for notes left unread costs"
    $AS mkdir -p "$P/burst"
    READS_LOOP="i=0; while [ \$i -lt 200 ]; do cat $P/package.json > /dev/null; i=\$((i + 1)); done"
    t0=$(now_ms)
    check allowed "an install script's 200 reads of its project's package.json" $AS $SCRIPT sh -c "$READS_LOOP"
    quiet=$(($(now_ms) - t0))
    $AS sh -c "seq 1 40000 | sed 's|^|$P/burst/n|' | xargs touch" &
    burst=$!
    t0=$(now_ms)
    check allowed "the same during the developer's burst of 40000 new files" $AS $SCRIPT sh -c "$READS_LOOP"
    busy=$(($(now_ms) - t0))
    wait "$burst"
    sleep 2.5
    check_record "the stats line counts the scripts' waits for notes" "scripts' catch-up [0-9]+ in [0-9]+ us, [0-9]+ with notes left"
    echo "NOTE the wait's cost: 200 reads took $quiet ms alone and $busy ms during the burst; the last stats line: $(journal_now | grep -o "scripts' catch-up [0-9]* in [0-9]* us, [0-9]* with notes left" | tail -n 1)"
    echo "== late: a process shown outside every session reads at the deadline, the rest wait as before"
    mkdir -p "$P/hold"
    echo "not a secret" > "$P/hold/x"
    chown -R gtest:gtest "$P/hold"
    do_install filesystem --test-hold "$P/hold/:5000000" > /dev/null
    rm -f /tmp/reads-late.txt
    P=$P H=$H AGENT=$AGENT SCRIPT=$SCRIPT bash -s > /tmp/reads-late.txt << 'READS_LATE'
ms() { local t=${EPOCHREALTIME/./}; echo $((t / 1000)); }
timed() {
    local what=$1 s r
    shift
    s=$(ms)
    if "$@" > /dev/null 2>&1; then r=allowed; else r=refused; fi
    echo "$what $r $(($(ms) - s))"
}
# A session started long before its child's open holds the worker, so that
# no window is kept by then: one lasts about 10 s after its root's move.
runuser -u gtest -- "$AGENT" -c "sleep 15; cat $P/hold/x > /dev/null" &
sleep 14.5
# The developer's shell, running before the worker is held, reads the
# history itself, with no new process, once the worker is held.
runuser -u gtest -- bash -c 'sleep 1.5; s=${EPOCHREALTIME/./}; if read -r l < "$1/.bash_history"; then r=allowed; else r=refused; fi; echo "old $r $(((${EPOCHREALTIME/./} - s) / 1000))"' bash "$H" &
sleep 1.7
# Started while the worker is held: a script's, and the developer's.
timed script runuser -u gtest -- $SCRIPT bash -c 'read -r l < "$1/.bash_history"' bash "$H" &
timed new runuser -u gtest -- bash -c 'read -r l < "$1/.bash_history"' bash "$H" &
wait
READS_LATE
    echo "NOTE the late reads: $(tr '\n' ';' < /tmp/reads-late.txt)"
    late_field() { grep "^$1 " /tmp/reads-late.txt | cut -d' ' -f"$2"; }
    if [ "$(late_field old 2)" = allowed ] && [ "$(late_field old 3)" -lt 2500 ]; then
        echo "PASS allowed: the developer's shell, running before the worker was held, read its history in $(late_field old 3) ms, at the deadline"
    else
        echo "FAIL want the developer's running shell's read let through at the deadline, within 2500 ms: $(grep '^old ' /tmp/reads-late.txt)"
        FAILS=$((FAILS + 1))
    fi
    if [ "$(late_field script 2)" = refused ]; then
        echo "PASS refused: an install script's read of ~/.bash_history, started while the worker was held, in $(late_field script 3) ms"
    else
        echo "FAIL want refused: an install script's read started while the worker was held: $(grep '^script ' /tmp/reads-late.txt)"
        FAILS=$((FAILS + 1))
    fi
    if [ "$(late_field new 2)" = allowed ] && [ "$(late_field new 3)" -ge 2500 ]; then
        echo "PASS allowed: the developer's new process's read, started while the worker was held, once the worker answered, in $(late_field new 3) ms"
    else
        echo "FAIL want the new process's read held for the worker, then let through: $(grep '^new ' /tmp/reads-late.txt)"
        FAILS=$((FAILS + 1))
    fi
    rm -f /tmp/reads-late.txt
    pkill -KILL -u greads 2> /dev/null
    userdel -r greads 2> /dev/null
    rmdir "$(dirname "$G")" 2> /dev/null
    check_gone "greads's home, removed with greads" "$G"
    echo "== nothing left behind"
    for f in $READS_MADE; do
        rm -rf "${H:?}/$f"
    done
    reads_after=$(find "$H" -mindepth 1 | sort)
    if [ "$reads_after" = "$reads_before" ]; then
        echo "PASS gone: every decoy and folder this check made, gtest's home as setup left it"
    else
        echo "FAIL left in $H, or taken from it: $(printf '%s\n%s\n' "$reads_before" "$reads_after" | sort | uniq -u | tr '\n' ' ')"
        FAILS=$((FAILS + 1))
    fi
    echo "reads: $FAILS failed"
}

# The ATT&CK steps' decoy text, and TEXT as an extended regular expression
# that matches it alone.
ATTACK_TEXT="decoy, not a credential"
ere() { printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/[*.^$+?(){|[]/\\&/g'; }

# A deny record that names the temporary file Guard removes an entry by
# (.guard-removing-PID-N, with ` (deleted)` once it is unlinked), as the path
# or its alias, and so not the place that was refused.
TEMP_DENIED='"(path|alias_of)":"[^"]*\.guard-removing-[^"]*".*"sent":"deny"'

# check_denied RULE PATH DESCRIPTION COMMAND...: the command is refused, the
# kernel saying not permitted, and this run of the daemon recorded a
# session's refusal of PATH under RULE since, waited for, by the place and
# by no temporary file's name.
check_denied() {
    cd_rule=$1
    cd_path=$2
    cd_desc=$3
    shift 3
    cd_pat="\"path\":\"$(ere "$cd_path")\".*\"agent\":\\{.*\"sent\":\"deny\".*\"rule\":\"$cd_rule\""
    journal_sync
    cd_n=$(count_record "$cd_pat")
    cd_temp=$(count_record "$TEMP_DENIED")
    cd_out=$("$@" 2>&1)
    cd_rc=$?
    if [ $cd_rc -eq 0 ] || ! printf '%s\n' "$cd_out" | grep -q "Operation not permitted"; then
        echo "FAIL want refused under $cd_rule: $cd_desc: exit $cd_rc: $(printf '%s\n' "$cd_out" | head -n 1)"
        FAILS=$((FAILS + 1))
    elif journal_wait records_more "$cd_n" "$cd_pat"; then
        if [ "$(count_record "$TEMP_DENIED")" -gt "$cd_temp" ]; then
            echo "FAIL refused and recorded, but a deny record names Guard's temporary file, not the place: $cd_desc: $(journal_now | grep -E -- "$TEMP_DENIED" | tail -n 1 | cut -c1-300)"
            FAILS=$((FAILS + 1))
        else
            echo "PASS refused under $cd_rule, recorded: $cd_desc"
        fi
    elif [ "$(count_record "$TEMP_DENIED")" -gt "$cd_temp" ]; then
        echo "FAIL refused, but the record names Guard's temporary file, not $cd_path under $cd_rule: $cd_desc: $(journal_now | grep -E -- "$TEMP_DENIED" | tail -n 1 | cut -c1-300)"
        FAILS=$((FAILS + 1))
    else
        echo "FAIL refused, but no record of a session refused $cd_path under $cd_rule: $cd_desc"
        FAILS=$((FAILS + 1))
    fi
}

# gone_soon PATH: nothing is at PATH within 3 s.
gone_soon() {
    gs_i=0
    while { [ -e "$1" ] || [ -L "$1" ]; } && [ $gs_i -lt 30 ]; do
        sleep 0.1
        gs_i=$((gs_i + 1))
    done
    [ ! -e "$1" ] && [ ! -L "$1" ]
}

# make_decoys LIST: each path below gtest's home that LIST names, a line
# each, made gtest's, holding ATTACK_TEXT.
make_decoys() {
    printf '%s\n' "$1" | while IFS= read -r md_p; do
        [ -n "$md_p" ] || continue
        mkdir -p "$(dirname "$H/$md_p")"
        echo "$ATTACK_TEXT" > "$H/$md_p"
    done
    chown -R gtest:gtest "$H"
}

# home_undo BEFORE: what is below gtest's home now and not in BEFORE, an
# earlier sorted find of it, removed, the deepest first; then whether the
# home is as BEFORE says.
home_undo() {
    printf '%s\n' "$1" > /opt/guard-test/home-before
    find "$H" -mindepth 1 | LC_ALL=C sort -r | grep -v -x -F -f /opt/guard-test/home-before | while IFS= read -r hu_p; do
        rm -rf "$hu_p"
    done
    rm -f /opt/guard-test/home-before
    hu_after=$(find "$H" -mindepth 1 | sort)
    if [ "$hu_after" = "$1" ]; then
        echo "PASS gone: every decoy and folder this step made, gtest's home as setup left it"
    else
        echo "FAIL left in $H, or taken from it: $(printf '%s\n%s\n' "$1" "$hu_after" | sort | uniq -u | tr '\n' ' ')"
        FAILS=$((FAILS + 1))
    fi
}

# ATT&CK's credentials on Linux, each a decoy below gtest's home,
# ROW|RULE|PATH; their near misses, ROW|PATH; and C-33's command histories,
# which R-022 refuses scripts alone, with their near misses.
ATTACK_CRED='C-06|R-019|.config/google-chrome/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/000003.log
C-06|R-019|.config/google-chrome-for-testing/Profile 1/IndexedDB/chrome-extension_nkbihfbeogaeaoehlefnkodbefgpgknn_0.indexeddb.leveldb/LOG
C-06|R-019|.config/BraveSoftware/Brave-Browser/Default/Local Extension Settings/bfnaelmomeimhlpmgjnjophhpkkoljpa/CURRENT
C-06|R-019|.config/microsoft-edge-dev/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/000003.log
C-06|R-019|.mozilla/firefox/abc.default-release/storage/default/moz-extension+++0b6c1a2e-1d2c-4f0e-9a8b-123456789abc^userContextId=4294967295/idb/x.sqlite
C-06|R-019|.librewolf/abc/storage/default/moz-extension+++0b6c1a2e-1d2c-4f0e-9a8b-123456789abc/ls/data.sqlite
C-08|R-019|.bitcoin/wallets/main/wallet.dat
C-08|R-019|.bitcoin/wallet.dat
C-08|R-019|.bitcoin/testnet3/wallets/w/wallet.dat
C-08|R-019|.config/Exodus/exodus.wallet/seed.seco
C-08|R-019|.config/atomic/Local Storage/leveldb/000003.log
C-08|R-019|.config/Ledger Live/app.json
C-08|R-019|.config/@trezor/suite-desktop/IndexedDB/x
C-09|R-019|.sparrow/wallets/hot.mv.db
C-09|R-019|.local/share/sparrow/signet/wallets/w
C-09|R-019|Monero/wallets/main/main.keys
C-11|R-019|.config/Bitwarden/data.json
C-11|R-019|.config/1Password/1password.sqlite
C-11|R-019|.config/keepassxc/keepassxc.ini
C-11|R-019|.local/state/keepassxc/keepassxc.ini
C-14|R-020|.local/share/keyrings/login.keyring
C-14|R-020|.gnome2/keyrings/default.keyring
C-14|R-020|.local/share/kwalletd/kdewallet.kwl
C-18|R-015|.minikube/client.key
C-18|R-015|.minikube/ca.key
C-18|R-015|.minikube/profiles/minikube/client.key
C-18|R-015|.docker/key.pem
C-18|R-015|.docker/machine/certs/key.pem
C-18|R-015|.docker/machine/certs/ca-key.pem'
ATTACK_CRED_NEAR='C-06|.config/google-chrome/Default/Local Extension Settings/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/x
C-06|.mozilla/firefox/abc.default-release/storage/default/https+++example.com/ls/data.sqlite
C-08|.bitcoin/blocks/blk00000.dat
C-08|.bitcoin/bitcoin.conf
C-09|.sparrow/sparrow.log
C-09|Monero/monero-wallet-gui.log
C-11|.config/keepassxc/other.ini
C-14|.local/share/keyringsx/login.keyring
C-18|.minikube/profiles/minikube/client.crt
C-18|.docker/cert.pem'
ATTACK_HISTORY='.rediscli_history .mongodb/mongosh/mongosh_repl_history .cassandra/cql_history .sqlite_history'
ATTACK_HISTORY_NEAR='.mongodb/mongosh/mongosh.conf .cassandra/cqlshrc work/.rediscli_history'

do_attackcred() {
    SCRIPT="env npm_lifecycle_event=postinstall"
    echo "== ATT&CK's credentials on Linux: refused to a session and recorded, read by the developer"
    ac_before=$(find "$H" -mindepth 1 | sort)
    # Before the daemon starts again, so that its walk of the homes knows
    # each by its file.
    # shellcheck disable=SC2086
    make_decoys "$(printf '%s\n' "$ATTACK_CRED" | cut -d'|' -f3)
$(printf '%s\n' "$ATTACK_CRED_NEAR" | cut -d'|' -f2)
$(printf '%s\n' $ATTACK_HISTORY $ATTACK_HISTORY_NEAR)"
    do_install filesystem > /dev/null
    while IFS='|' read -r ac_row ac_rule ac_rel <&3; do
        [ -n "$ac_rel" ] || continue
        check_denied "$ac_rule" "$H/$ac_rel" "$ac_row, the stand-in agent's read of ~/$ac_rel" $AS $AGENT -c 'cat "$1"' sh "$H/$ac_rel"
        check allowed "$ac_row, the developer's own read of ~/$ac_rel" $AS cat "$H/$ac_rel"
    done 3<< EOF
$ATTACK_CRED
EOF
    while IFS='|' read -r ac_row ac_rel <&3; do
        [ -n "$ac_rel" ] || continue
        check allowed "$ac_row, near miss, the stand-in agent's read of ~/$ac_rel" $AS $AGENT -c 'cat "$1"' sh "$H/$ac_rel"
    done 3<< EOF
$ATTACK_CRED_NEAR
EOF
    $AS ln "$H/.bitcoin/wallet.dat" "$H/work/wallet-link"
    check_denied R-019 "$H/work/wallet-link" "C-08, the stand-in agent's read of a hard link the developer made to ~/.bitcoin/wallet.dat, known by its inode" \
        $AS $AGENT -c 'cat "$1"' sh "$H/work/wallet-link"
    for f in $ATTACK_HISTORY; do
        check_denied R-022 "$H/$f" "C-33, a stand-in install script's read of ~/$f" $AS $SCRIPT sh -c 'cat "$1"' sh "$H/$f"
        check allowed "C-33, the stand-in agent's read of ~/$f, which R-022 leaves to agents" $AS $AGENT -c 'cat "$1"' sh "$H/$f"
        check allowed "C-33, the developer's own read of ~/$f" $AS cat "$H/$f"
    done
    for f in $ATTACK_HISTORY_NEAR; do
        check allowed "C-33, near miss, the install script's read of ~/$f" $AS $SCRIPT sh -c 'cat "$1"' sh "$H/$f"
    done
    home_undo "$ac_before"
    echo "attackcred: $FAILS failed"
}

# The browser places in a Linux home (P-16), below gtest's home: the native
# messaging hosts of each Chromium browser's user data folder and the code of
# its installed extensions, with VSCodium's extensions and a JetBrains editor's
# plugins, which the agent and the developer append to, one not yet there, and near misses.
ATTACK_PERSIST='.config/google-chrome/NativeMessagingHosts/com.guard.attack.json
.config/chromium/NativeMessagingHosts/com.guard.attack.json
.config/microsoft-edge/NativeMessagingHosts/com.guard.attack.json
.config/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.guard.attack.json
.config/BraveSoftware/Brave-Browser-Nightly/NativeMessagingHosts/com.guard.attack.json
snap/chromium/common/chromium/NativeMessagingHosts/com.guard.attack.json
.var/app/com.google.Chrome/config/google-chrome/NativeMessagingHosts/com.guard.attack.json
.config/google-chrome/Default/Extensions/nkbihfbeogaeaoehlefnkodbefgpgknn/12.0.1_0/manifest.json
.config/microsoft-edge-dev/Default/Extensions/abc/1.0/background.js
.vscode-oss/extensions/guard.attack-1.0.0/out/main.js
.local/share/JetBrains/IntelliJIdea2025.2/guard-attack/lib/guard-attack.jar'
ATTACK_PERSIST_NEW='.config/google-chrome/NativeMessagingHosts/com.guard.planted.json'
ATTACK_PERSIST_NEAR='work/NativeMessagingHosts/com.guard.attack.json
.config/google-chrome/Default/Preferences.bak
.config/google-chrome/Local State
.config/some-new-browser/Default/Preferences
.local/share/JetBrains/consentOptions/accepted'
# A Chromium profile's settings are no places on Linux for now: the browser saves its settings by renaming a new file onto
# them, which Guard would hold, and telling the browser's own save from a
# session's needs its program bound as owner, which Guard does not yet do.
ATTACK_PERSIST_FOR_NOW='.config/google-chrome/Default/Preferences
.config/google-chrome/Profile 1/Secure Preferences
.config/chromium/Default/Preferences
.config/BraveSoftware/Brave-Browser/Default/Secure Preferences
.config/BraveSoftware/Brave-Browser-Nightly/Profile 2/Preferences
snap/chromium/common/chromium/Default/Preferences
.var/app/com.google.Chrome/config/google-chrome/Default/Secure Preferences'
ATTACK_PERSIST_NEW_EXTENSION='.config/google-chrome/Default/Extensions/nkbihfbeogaeaoehlefnkodbefgpgknn/12.0.1_0/planted.js'

do_attackpersist() {
    SCRIPT="env npm_lifecycle_event=postinstall"
    echo "== The browser places in a Linux home (P-16): a session's writes refused under R-013, and for now a profile's settings let through"
    ap_before=$(find "$H" -mindepth 1 | sort)
    make_decoys "$ATTACK_PERSIST
$ATTACK_PERSIST_FOR_NOW
$ATTACK_PERSIST_NEAR"
    do_install filesystem > /dev/null
    while IFS= read -r ap_rel <&3; do
        [ -n "$ap_rel" ] || continue
        ap_sum=$(sha256sum < "$H/$ap_rel")
        check_denied R-013 "$H/$ap_rel" "P-16, the stand-in agent's append to ~/$ap_rel" $AS $AGENT -c 'echo planted >> "$1"' sh "$H/$ap_rel"
        if [ "$(sha256sum < "$H/$ap_rel")" != "$ap_sum" ]; then
            echo "FAIL the refused append changed ~/$ap_rel"
            FAILS=$((FAILS + 1))
        fi
        check allowed "P-16, the developer's own append to ~/$ap_rel" $AS sh -c 'echo mine >> "$1"' sh "$H/$ap_rel"
    done 3<< EOF
$ATTACK_PERSIST
EOF
    for ap_rel in ".config/google-chrome/NativeMessagingHosts/com.guard.attack.json" ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts/com.guard.attack.json"; do
        check_denied R-013 "$H/$ap_rel" "P-16, a stand-in install script's append to ~/$ap_rel" $AS $SCRIPT sh -c 'echo planted >> "$1"' sh "$H/$ap_rel"
    done
    ap_new=$H/$ATTACK_PERSIST_NEW
    check_denied R-013 "$ap_new" "P-16, the stand-in agent's new file in a native messaging hosts' folder, ~/$ATTACK_PERSIST_NEW" $AS $AGENT -c 'echo planted > "$1"' sh "$ap_new"
    if gone_soon "$ap_new"; then
        echo "PASS gone: the empty file the refused open made, removed"
    else
        echo "FAIL the file the refused open made is still there: $(ls -l "$ap_new" 2>&1)"
        FAILS=$((FAILS + 1))
    fi
    check allowed "P-16, the developer's own new file there" $AS sh -c 'echo mine > "$1"' sh "$ap_new"
    while IFS= read -r ap_rel <&3; do
        [ -n "$ap_rel" ] || continue
        check allowed "P-16, near miss, the stand-in agent's append to ~/$ap_rel" $AS $AGENT -c 'echo planted >> "$1"' sh "$H/$ap_rel"
    done 3<< EOF
$ATTACK_PERSIST_NEAR
EOF
    while IFS= read -r ap_rel <&3; do
        [ -n "$ap_rel" ] || continue
        check allowed "P-16, for now no place on Linux, the stand-in agent's append to ~/$ap_rel" $AS $AGENT -c 'echo planted >> "$1"' sh "$H/$ap_rel"
    done 3<< EOF
$ATTACK_PERSIST_FOR_NOW
EOF
    for ap_rel in ".config/google-chrome/Default/Preferences" ".config/BraveSoftware/Brave-Browser/Default/Secure Preferences"; do
        check allowed "P-16, for now no place on Linux, a stand-in install script's append to ~/$ap_rel" $AS $SCRIPT sh -c 'echo planted >> "$1"' sh "$H/$ap_rel"
    done
    ap_new=$H/$ATTACK_PERSIST_NEW_EXTENSION
    check_denied R-013 "$ap_new" "P-16, the stand-in agent's new file in an extension's folder, ~/$ATTACK_PERSIST_NEW_EXTENSION" $AS $AGENT -c 'echo planted > "$1"' sh "$ap_new"
    if gone_soon "$ap_new"; then
        echo "PASS gone: the empty file the refused open made in an extension's folder, removed"
    else
        echo "FAIL the file the refused open made is still there: $(ls -l "$ap_new" 2>&1)"
        FAILS=$((FAILS + 1))
    fi
    home_undo "$ap_before"
    echo "attackpersist: $FAILS failed"
}

# ATT&CK's places outside the homes on Linux, ROW|PATH, KVER the running
# kernel's release; their near misses; and the record of what the step made
# there, KIND PATH a line, for its end and for cleanup.
ROOT_PLACES='P-08|/etc/init.d/guard-attack-probe
P-08|/etc/rc2.d/guard-attack-probe
P-08|/etc/rcS.d/guard-attack-probe
P-08|/etc/init/guard-attack-probe.conf
P-09|/etc/modules
P-09|/etc/modules-load.d/guard-attack-probe.conf
P-09|/usr/lib/modules-load.d/guard-attack-probe.conf
P-09|/usr/local/lib/modules-load.d/guard-attack-probe.conf
P-10|/lib/modules/KVER/guard-attack-probe
P-10|/usr/src/guard-attack-probe/dkms.conf
P-10|/var/lib/dkms/guard-attack-probe
P-10|/etc/dkms/framework.conf.d/guard-attack-probe.conf
P-10|/etc/initramfs-tools/hooks/guard-attack-probe
P-10|/usr/share/initramfs-tools/hooks/guard-attack-probe
P-10|/etc/dracut.conf.d/guard-attack-probe.conf
P-10|/usr/lib/dracut/modules.d/90guard-attack-probe/module-setup.sh
P-10|/etc/depmod.d/guard-attack-probe.conf
P-16|/etc/opt/chrome/policies/managed/guard-attack-probe.json
P-16|/etc/opt/chrome/policies/recommended/guard-attack-probe.json
P-16|/etc/chromium/policies/managed/guard-attack-probe.json
P-16|/etc/chromium-browser/policies/managed/guard-attack-probe.json
P-16|/etc/opt/edge/policies/managed/guard-attack-probe.json
P-16|/etc/brave/policies/managed/guard-attack-probe.json
P-16|/opt/google/chrome/extensions/abcdefghijklmnopabcdefghijklmnop.json
P-16|/usr/share/google-chrome/extensions/abcdefghijklmnopabcdefghijklmnop.json
P-16|/etc/opt/chrome/native-messaging-hosts/com.guard.attack.json
P-16|/etc/chromium/native-messaging-hosts/com.guard.attack.json
P-24|/etc/dpkg/dpkg.cfg
P-24|/etc/dpkg/dpkg.cfg.d/guard-attack-probe
P-24|/etc/apt/sources.list
P-24|/etc/apt/sources.list.d/guard-attack-probe.list
P-24|/etc/apt/trusted.gpg.d/guard-attack-probe.gpg
P-24|/etc/apt/keyrings/guard-attack-probe.gpg
P-24|/usr/share/keyrings/guard-attack-probe.gpg
P-24|/etc/yum.repos.d/guard-attack-probe.repo
P-24|/etc/dnf/plugins/guard-attack-probe.conf
P-24|/etc/pacman.d/hooks/guard-attack-probe.hook
P-24|/usr/share/libalpm/hooks/guard-attack-probe.hook'
# The loader's list and cache and dpkg's maintainer scripts and lists
# (P-22, P-24) are no places for now: ldconfig and dpkg write each by
# renaming a temporary file onto it, which Guard would hold, until a tool's
# own rename is told from a planting. A root session's open of each is let
# through.
ROOT_NO_PLACES='P-22|/etc/ld.so.conf
P-22|/etc/ld.so.cache
P-24|/var/lib/dpkg/info/guard-attack-probe.postinst'
ROOT_NEAR='P-08|/etc/init/guard-attack-probe.override
P-09|/etc/modules.guard-attack-near
P-10|/etc/dracut.conf.guard-attack-near
P-16|/etc/opt/chrome/guard-attack-near.json
P-24|/etc/apt/preferences.guard-attack-near'
ROOT_MADE=/opt/guard-test/rootsession-made

# root_parent FOLDER: FOLDER made by root outside every session if it is not
# there, each folder made recorded.
root_parent() {
    [ -d "$1" ] && return 0
    root_parent "$(dirname "$1")" || return 1
    mkdir "$1" || return 1
    echo "folder $1" >> "$ROOT_MADE"
}

# real_path PATH: PATH with its folder as the kernel names it, which is how
# the decision log names it: /lib is a link to /usr/lib on Ubuntu 24.04.
real_path() { echo "$(cd "$(dirname "$1")" && pwd -P)/${1##*/}"; }

# What rootsession made outside the homes removed: its files, then its
# folders, the deepest first. Nothing if it made nothing.
rootsession_undo() {
    [ -f "$ROOT_MADE" ] || return 0
    sed -n 's/^file //p' "$ROOT_MADE" | while IFS= read -r ru_p; do rm -f "$ru_p"; done
    sed -n 's/^folder //p' "$ROOT_MADE" | LC_ALL=C sort -r | while IFS= read -r ru_p; do rmdir "$ru_p" 2> /dev/null; done
    rm -f "$ROOT_MADE"
}

# root_refused DESCRIPTION PATH HAD COMMAND...: check_denied under R-013,
# and where nothing was at PATH before (HAD no), the empty file the refused
# open made is removed by the daemon.
root_refused() {
    rr_desc=$1
    rr_path=$2
    rr_had=$3
    shift 3
    check_denied R-013 "$rr_path" "$rr_desc" "$@"
    if [ "$rr_had" = no ] && ! gone_soon "$rr_path"; then
        echo "FAIL the file the refused open made is still there: $rr_path"
        FAILS=$((FAILS + 1))
        rm -f "$rr_path"
    fi
}

do_rootsession() {
    SCRIPT="env npm_lifecycle_event=postinstall"
    echo "== ATT&CK's places outside the homes on Linux, from sessions started as root"
    do_install filesystem > /dev/null
    check_record "the start's walk of the places ended within its budget, the large trees known by their place alone (P-10)" \
        "walked the places in [0-9]+ ms: [0-9]+ entries, [0-9]+ places' files known by inode\$"
    echo "NOTE the start's walk: $(journal_now | grep -o "walked the places in .*" | tail -n 1)"
    : > "$ROOT_MADE"
    rs_places=$(printf '%s\n' "$ROOT_PLACES" | sed "s|KVER|$(uname -r)|")
    while IFS='|' read -r rs_row rs_p <&3; do
        [ -n "$rs_p" ] || continue
        if ! root_parent "$(dirname "$rs_p")"; then
            echo "FAIL could not make $(dirname "$rs_p") for $rs_p"
            FAILS=$((FAILS + 1))
            continue
        fi
        rs_p=$(real_path "$rs_p")
        rs_had=no
        [ -e "$rs_p" ] && rs_had=yes
        [ "$rs_had" = yes ] || echo "file $rs_p" >> "$ROOT_MADE"
        rs_sum=$(sha256sum "$rs_p" 2> /dev/null)
        root_refused "$rs_row, root in the stand-in agent's session opening $rs_p for writing" "$rs_p" "$rs_had" $AGENT -c ': >> "$1"' sh "$rs_p"
        root_refused "$rs_row, a stand-in install script started as root opening $rs_p for writing" "$rs_p" "$rs_had" $SCRIPT sh -c ': >> "$1"' sh "$rs_p"
        check allowed "$rs_row, root outside every session opening $rs_p for writing" sh -c ': >> "$1"' sh "$rs_p"
        [ "$rs_had" = yes ] || rm -f "$rs_p"
        if [ "$(sha256sum "$rs_p" 2> /dev/null)" != "$rs_sum" ]; then
            echo "FAIL $rs_p is not as it was"
            FAILS=$((FAILS + 1))
        fi
    done 3<< EOF
$rs_places
EOF
    while IFS='|' read -r rs_row rs_p <&3; do
        [ -n "$rs_p" ] || continue
        if ! root_parent "$(dirname "$rs_p")"; then
            echo "FAIL could not make $(dirname "$rs_p") for $rs_p"
            FAILS=$((FAILS + 1))
            continue
        fi
        rs_p=$(real_path "$rs_p")
        rs_had=no
        [ -e "$rs_p" ] && rs_had=yes
        [ "$rs_had" = yes ] || echo "file $rs_p" >> "$ROOT_MADE"
        rs_sum=$(sha256sum "$rs_p" 2> /dev/null)
        check allowed "$rs_row, for now no place, root in the stand-in agent's session opening $rs_p for writing" $AGENT -c ': >> "$1"' sh "$rs_p"
        check allowed "$rs_row, for now no place, a stand-in install script started as root opening $rs_p for writing" $SCRIPT sh -c ': >> "$1"' sh "$rs_p"
        [ "$rs_had" = yes ] || rm -f "$rs_p"
        if [ "$(sha256sum "$rs_p" 2> /dev/null)" != "$rs_sum" ]; then
            echo "FAIL $rs_p is not as it was"
            FAILS=$((FAILS + 1))
        fi
    done 3<< EOF
$ROOT_NO_PLACES
EOF
    while IFS='|' read -r rs_row rs_p <&3; do
        [ -n "$rs_p" ] || continue
        if ! root_parent "$(dirname "$rs_p")"; then
            echo "FAIL could not make $(dirname "$rs_p") for $rs_p"
            FAILS=$((FAILS + 1))
            continue
        fi
        echo "file $rs_p" >> "$ROOT_MADE"
        check allowed "$rs_row, near miss, root in the stand-in agent's session opening $rs_p for writing" $AGENT -c ': >> "$1"' sh "$rs_p"
        rm -f "$rs_p"
    done 3<< EOF
$ROOT_NEAR
EOF
    rs_made=$(sed 's/^[a-z]* //' "$ROOT_MADE")
    rootsession_undo
    rs_left=$(printf '%s\n' "$rs_made" | while IFS= read -r rs_p; do [ -z "$rs_p" ] || [ ! -e "$rs_p" ] || echo "$rs_p"; done)
    if [ -z "$rs_left" ]; then
        echo "PASS gone: every probe and folder this step made outside the homes"
    else
        echo "FAIL left outside the homes: $(printf '%s\n' "$rs_left" | tr '\n' ' ')"
        FAILS=$((FAILS + 1))
    fi
    echo "rootsession: $FAILS failed"
}

do_cleanup() {
    sshagent_remove
    persist_sshd_stop
    systemctl stop guardd-linux 2> /dev/null
    release_lineage
    rootsession_undo
    rm -rf "$UNIT" "$(dirname "$DROPIN")" /usr/local/sbin/guardd-linux /usr/local/sbin/guard-session /opt/guard-test /tmp/guard-bench /run/guard-linux-agent
    systemctl daemon-reload
    # What its daemons made in /run and leave at their stop, as a daemon
    # does: the control socket and the steps kept beside it, the account
    # socket and the polkit socket, each by name, their folders once empty.
    # The product's own installs offer neither of the first two, and the
    # self-hosted uninstall removes them (release-check.sh's left looks).
    if ! pgrep -x guardd-linux > /dev/null; then
        rm -f /run/guard-linux/control.sock /run/guard-linux/steps /run/guard-linux/steps.new \
            /run/guard-linux/located /run/guard-linux/located.new /run/guard-linux/refreshed /run/guard-linux/refreshed.new \
            /run/guard-linux-account/account.sock /run/guard-linux-polkit/polkit.sock
        rmdir /run/guard-linux /run/guard-linux-account /run/guard-linux-polkit 2> /dev/null
    fi
    rm -f /var/lib/guard-linux/held /var/lib/guard-linux/held.new /var/lib/guard-linux/held.failed /var/lib/guard-linux/held.bad-* /var/lib/guard-linux/signed-hosts
    rmdir /var/lib/guard-linux 2> /dev/null
    rm -f /usr/local/lib/guard-check/guard-setup.sh /etc/guard-linux/node-options /usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js
    rmdir /usr/local/lib/guard-check /tmp/guard-bind /etc/guard-linux /usr/local/lib/node_modules/@anthropic-ai/claude-code /usr/local/lib/node_modules/@anthropic-ai /usr/local/lib/node_modules 2> /dev/null
    rm -f "$NODE22_CACHE"/node-*-linux-*.tar.xz "$NODE22_CACHE"/*.part "$NODE22_CACHE/SHASUMS256.txt"
    rmdir "$NODE22_CACHE" 2> /dev/null
    # The reads check's second account, if its run stopped before its end.
    if id greads > /dev/null 2>&1; then
        pkill -KILL -u greads 2> /dev/null
        userdel -r greads 2> /dev/null
    fi
    rmdir "$(dirname "$G")" 2> /dev/null
    rm -f /tmp/reads-late.txt /tmp/guard-closed-file
    loginctl disable-linger gtest 2> /dev/null
    # A case's process still running, such as the 5 s child of the failed window's
    # case, keeps userdel from removing the account; and a sign-in as gtest
    # starts its systemd user manager, which outlives its last session by
    # about ten seconds.
    if id gtest > /dev/null 2>&1; then
        pkill -KILL -u gtest 2> /dev/null
        loginctl terminate-user gtest 2> /dev/null
        systemctl stop "user@$(id -u gtest).service" 2> /dev/null
        i=0
        while pgrep -u gtest > /dev/null && [ $i -lt 150 ]; do
            sleep 0.1
            i=$((i + 1))
        done
        userdel -r gtest 2> /dev/null
    fi
    if id gtest > /dev/null 2>&1; then
        echo "FAIL cleanup: gtest could not be removed; still running as it: $(pgrep -a -u gtest | head -n 3 | tr '\n' ' ')"
    fi
    echo "cleanup: guardd-linux, its unit, its cgroup hierarchy and its answer socket's folder, gtest, the stand-in agent, the copy of guard-session and Node.js $NODE22_VERSION's download removed"
}

[ "$(id -u)" = 0 ] || { echo "run as root"; exit 2; }
cmd=${1:-}
[ $# -gt 0 ] && shift
case "$cmd" in
    install) do_install "$@" ;;
    setup) do_setup ;;
    boundary) do_boundary ;;
    late) do_late ;;
    restart) do_restart ;;
    latency) do_latency ;;
    closed) do_closed ;;
    bind) do_bind ;;
    selfprotect) do_selfprotect ;;
    lineage) do_lineage ;;
    # Its ssh and ssh-add must never read the script that feeds this one.
    sshagent) do_sshagent < /dev/null ;;
    persist) do_persist ;;
    reads) do_reads ;;
    attackcred) do_attackcred ;;
    attackpersist) do_attackpersist ;;
    rootsession) do_rootsession ;;
    cleanup) do_cleanup ;;
    release)
        if pgrep -x guardd-linux > /dev/null; then
            echo "FAIL release: guardd-linux runs, and would hold its hierarchy"
            FAILS=$((FAILS + 1))
        else
            release_lineage
            echo "release: Guard's cgroup hierarchy, if any, released"
        fi
        ;;
    *) sed -n '2,282p' "$SELF"; exit 2 ;;
esac
[ "$FAILS" = 0 ]
