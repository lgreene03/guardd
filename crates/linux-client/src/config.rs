//! Command-line parsing for `guardd-linux`.

use std::ffi::OsString;
use std::time::Duration;

use lineage::{Matcher, RootRule};
use model::{AgentKind, Mode};
use policy::{Consumer, Identity};

pub const USAGE: &str = "\
usage: guardd-linux (--enforce|--observe) [--marks filesystem|inodes]
                    [--root KIND:path:/abs | --root KIND:file:NAME
                     | --root KIND:script:/PATTERN | --root install_script:npm
                     | --root build_script:cargo | --root build_script:python
                     | --root build_script:ruby]...
                    [--default-roots] [--consumer NAME:file:/PATH:sha256:HEX]...
                    [--consumers-file /abs/FILE] [--git-helper /abs/FILE]
                    [--no-session-cores] [--stand-in] [--held-file /abs/FILE]
                    [--canaries-register /abs/FILE]
                    [--home /abs]... [--closed /abs]... [--deadline-ms N]
                    [--stats-every SECONDS] [--run ID]
                    [--control /abs/SOCKET | --no-control]
                    [--account-socket /abs/SOCKET [--account-allow ACCOUNT]...]
                    [--polkit-socket /abs/SOCKET]
                    [--report-socket /abs/SOCKET]
                    [--decision-log /abs/FILE [--log-level decisions|sessions|all]]
                    [--starts-file /abs/FILE]
                    [--analyser-action off|told|paused
                     (--analyser-hold DETECTOR)... [--analyser-per-day N]]
                    [--agent-socket /abs/SOCKET [--agent-proxy ACCOUNT:DEVELOPER]...]
                    [--agent-client ssh:file:/PATH:sha256:HEX]...
                    [--agent-clients-file /abs/FILE] [--agent-client-setgid]
                    [--outside on|off] [--open-flags on|off]
                    [--session-bus told|refused]
                    [--root-sockets told|scripts|all]
                    [--signals off|told|refused] [--attach off|told|refused]
                    [--input off|told|refused] [--history off|told]
                    [--volumes off|told [--volume /abs/MOUNT]... [--volume-own /abs/MOUNT]...]
                    [--guard-files off|told|refused]
                    [--guard-signals off|told|refused]
                    [--path-lookalike off|told|refused]
                    [--traces off|told|refused]
                    [--exec-by-fd off|told|refused]
                    [--hidden-attributes off|told]
                    [--module-loads off|told|refused]
                    [--trace-programs off|told|refused]
                    [--system-secrets off|told|refused]
                    [--session-tools off|told]
                    [--device-capture off|told|refused] [--device-raw off|told|refused]
                    [--bus-proxy /abs/PATH]
                    [--bus-socket /abs/SOCKET [--bus-account ACCOUNT]...
                     [--secret-items-file /abs/FILE]]
                    [--remote-sessions off|told|refused]
                    [--content-sessions off|told|refused
                     (--handler NAME=own:PATH | --handler NAME=child:PATH
                      | --handler NAME=mediator:PATH)...]
                    [--exposed-sessions off|told|refused
                     [--listing-interval-s SECONDS]]
                    [--network off|told|on [--network-agents told|refused]
                     [--network-remote off|told|refused]
                     [--network-host LIST=HOST]... [--network-dns-account NAME]
                     [--network-dns-port PORT] [--network-dns-socket /abs/SOCKET]]
                    [--tripwire off|told|paused|stopped
                     [--tripwire-threshold N] [--tripwire-window-s SECONDS]
                     [--tripwire-day-threshold N]]
                    [--disguise off|told]
       guardd-linux --polkit-ask PID [--polkit-socket /abs/SOCKET]
       guardd-linux --check-handler NAME=own:PATH|NAME=child:PATH|NAME=mediator:PATH

  Guard's daemon on Linux. It refuses every process in an agent's
  or an install or build script's session the developer's credential files,
  and a script's start of a coding agent (R-012), through fanotify's
  permission events; it tracks lineage through the process events
  connector. Linux programs carry no signature Guard reads, so a
  credential's own tool is bound by its file: --consumer names the tool's
  credential (ssh, git, gh, aws, npm, netrc, registry, kubectl, docker or
  terraform), its executable's path with every link resolved, and that
  file's SHA-256, recorded once the file was checked against its package's
  record. From a session it may open its credential only as that file, root's
  alone down its path, with that digest, untraced, and with no loader
  variable or mapped file that is not root's alone; and only while Yama's
  ptrace_scope is 2 or 3, since below that a process may change another of
  its user's code and leave no tracer. Once ptrace_scope is seen lower, no
  consumer binds until guardd-linux starts again. Without --consumer, every
  credential is refused to every session process, its own tool included.
  --consumers-file names a file of root's alone, it and every folder above
  it, holding more consumers, one NAME:file:/PATH:sha256:HEX a line, as the
  installer for a developer's machine records them; blank lines and lines
  starting with # are passed over, a line that is not a consumer by its file
  binds nothing, and ssh is never taken. A file that is not root's alone
  binds nothing. It is read at the start, and again when guardd-linux is
  sent SIGHUP, as systemctl reload does: while it is read every open waits,
  and one still waiting at the deadline is answered from the fail-closed
  path, so no open is decided with the consumers half read.
  --git-helper names Guard's own git helper, git-credential-guard, as the
  installer puts it, set-group-ID to a group no account holds. Recorded as
  a git consumer too, it alone is judged as a set-group-ID helper, and only
  for ~/.git-credentials and ~/.config/git/credentials: while its process holds the file's group, no
  process of its user can attach to it, so it binds whatever Yama's
  ptrace_scope, with fs.suid_dumpable 0 and no_new_privs and seccomp off.
  Any other consumer holding a group, set-group-ID itself or left one by its
  parent, is judged as every other consumer, and the log says so. None
  unless given.
  --stand-in, beside the daemon's own flags, runs no daemon but a stand-in
  for one while it restarts: for 180 s at most it refuses a session the files
  the daemon would refuse once its time was up, but those located by an
  environment variable (R-032), and judges nothing else.
  --stand-in-for-a-stall is the same, started by a daemon that is stuck and
  about to end itself, and ends once the next daemon judges.
  --starts-file names the file where a start that ends before it guards
  anything is counted: after five in a row each start waits first, a minute
  at most.
  --no-session-cores gives every program a session starts a limit of 0 on
  core files, soft and hard, as root at its exec, before any open it makes
  is decided. No process of its user can raise a hard limit, and its
  children inherit it, so while core dumps are written to a file rather
  than piped to a program, which is given a dump whatever the limit, no
  dump of a session's program is made, and a dumpable consumer can bind.
  A program whose start it missed, as one running before it started, keeps
  the limit it had. That alone binds nothing nor keeps anything from
  binding: a tool binds whenever its hard limit is 0, whoever set it, and
  the account may lower its own; what a missed start loses is the tool's
  history, so guardd-linux binds only a program it saw start. Off unless
  given.
  --canaries-register names the decoy credentials' register (R-030), a file
  of root's alone, it and every folder above it; none, canaries are off.
  Every decoy it lists joins the same lookup every open already reaches, at
  the same cost as an ordinary credential's; a session's touch of one is let
  through unless another rule already refuses it, and told either way, and a
  touch outside every session is told once a program and day. It is read at
  the start and again whenever it or a folder above it changes. A decoy's
  own digest in the register is never checked against its contents, since
  only guard on macOS makes a SHA-256 of one; Linux keeps whatever the
  register gives. --canaries-register names where decoys are watched; sudo
  guard canaries on, off, list and reader add|remove plant and manage the
  register, shared with macOS, and guard-setup.sh install/upgrade/uninstall
  call them too.
  --held-file names the record of the files held under R-013, which a
  session renamed into a place that runs code later and no process may
  open or run until it is removed; by default /var/lib/guard-linux/held,
  in a folder it makes root's alone. It is read at the start, before any
  open is answered, and written whenever a hold is added or let go, so a
  restart or a reboot releases none. A hold is let go only once its file is
  gone. While the record is there but cannot be read, is not root's alone,
  it and every folder above it, or holds a line that is no hold, every file
  in a place that runs code later is held, the developer's own start files
  among them, and the record is left as it is for root to put right.

  KIND is claude_code, codex, gemini_cli, copilot_cli, opencode,
  cursor_agent, aider, kiro_cli, cline, openclaw or install_script. A path
  may hold `*`, which stands for any one name, and start `/**/`, for any
  folders; a file name may end in `*`. --default-roots adds each of these
  agents however it was installed, their native programs by name or folder
  and those that are scripts by their script, and the npm, Cargo, Python
  and Ruby script rules.
  --marks filesystem (the default) sees every open on each file system that
  holds a home; inodes marks only the folders and files that hold
  credentials, found again every few seconds, and each closed folder.
  --home adds a home folder; by default every home under /home, and /root,
  read from /etc/passwd.
  --closed names a folder or file below which every open a session
  process makes is refused, whatever the open is for (R-026): in a CI job,
  the runner's temporary folder and the folder of the job's command files.
  Outside sessions nothing changes. An open is matched byte for byte by
  the path the kernel names the opened file by, every link resolved, so a
  symbolic link into the folder is refused, but a hard link to a file in
  it, or a file renamed out of it, is opened under another name and is
  not; and a rename, a removal or a link, which opens nothing, is not seen
  at all. While any path is closed, a session's open whose path the kernel
  cannot give is refused too. With --marks inodes only the files directly
  in each closed folder are seen, and nothing in one not there at the
  start. guard-session --closed hides the paths from the steps it runs.
  --deadline-ms is how long an open may wait for its answer before the
  watchdog answers it from the fail-closed path (default 1000). There an
  open below a closed path is refused whoever asks, but only after it has
  waited up to 10 s for the decision, so that a slow decision alone does
  not refuse the runner its own files.
  --control names the control socket, by default
  /run/guard-linux/control.sock, in a folder only root may enter, where
  guard-session, as root and in no session, asks it to open a CI step's
  session at its own child and to say what was refused to one; --no-control
  offers none.
  --account-socket offers a second socket, usually
  /run/guard-linux-account/account.sock, in a folder of root's any account
  may enter, where an account that is not root, in no session, in every
  namespace guardd-linux is in, with no_new_privs unset, no seccomp filter
  and guardd-linux's own security label, may ask for a CI step's session
  made as root, run as that account alone with every measure guard-session
  applies, and where the runner's hooks open and end that account's job
  record. guardd-linux starts only the guard-session beside its own
  program, which must be root's alone. Off unless given.
  --account-allow names an account, by name or number, that the account
  socket answers; given again, it names another. Each is looked up once,
  at the start, and one not found is left out, said. Any other account is
  refused as it connects, before anything it sent is read, and named in
  guardd-linux's line. With none named, the account socket answers no
  account. Root is never named.
  --polkit-socket offers a socket, usually
  /run/guard-linux-polkit/polkit.sock, where polkit's rule from the
  installer asks whether the process asking polkit for something is in a
  session, so that polkit refuses a session every request it decides, while
  the developer's own are left to polkit as before. It answers only root
  and polkit's own account, polkitd; any other is refused as it connects.
  Off unless given. --polkit-ask PID asks it, as the rule does, and prints
  session or none; it prints not running when no socket is there or no
  one listens on it, as once guardd-linux has stopped, which the rule
  leaves to polkit; and when guardd-linux listens but gives no answer
  within 2 s it prints why on standard error and exits 1, which the rule
  takes as a refusal.
  --report-socket offers the socket guard and its notifier read, usually
  /run/guard/guardd.sock, in a folder of root's any account may enter: it
  answers guard's status, blocks and watch requests, as guardd does on
  macOS, and changes nothing. Who asks is read from the connection: its
  user from the kernel, and its session from lineage. A process in a
  session is shown that session's blocks alone; any other the blocks of
  processes its user logged in to start or runs as; root every block. The
  newest 1000 blocks are given, and each is kept in blocks.jsonl beside the
  socket, root's, mode 600, read back at the next start, so they outlive a
  restart; in /run, not a reboot. Off unless given.
  --decision-log names the file each decision record is written to, root's
  alone, usually /var/lib/guard-linux/decisions.jsonl: its folder is made
  mode 700 if it is not there, and must be root's and writable by no one
  else, as must every folder above it; the file is mode 600, and rotates at
  50 MiB, five earlier files kept. Records then never reach standard output,
  the journal, which every account in adm, systemd-journal or wheel reads.
  Without it, each record is a line of standard output among the lines in
  words, as the CI action reads them.
  --analyser-action says what a request of the analyser's that a session be
  paused does: off (the default) refuses it; told answers it as one that
  would have paused and stops nothing; paused pauses the session, as the
  probing tripwire does and resumed the same way, by root alone, never ended.
  Only the detectors named by --analyser-hold, which are the owner's list and
  at least one with anything but off, may have a session paused; at most
  --analyser-per-day (3 unless given, 1 to 24) in a day and 2 in an hour.
  Each request is checked eight ways first, and a doubt is no pause.
  --log-level, with --decision-log, says which events of a session are
  recorded beside the decisions (decisions, the default, which records only
  what a rule decided and each session's start): sessions adds each program a
  session runs; all adds each file a session opens under a home folder or in
  a system place Guard lists (logs, release and package records, network,
  login and password settings, web roots), and each file it creates below a
  home folder, in /tmp, /var/tmp, /dev/shm, a volume's mount point or a web
  root, outside the folders that builds make, at most 100 a second for each
  session. Each makes the log grow with what sessions do, which has not been
  measured on Linux; the analyser reads them. What the developer runs outside
  every session is never recorded at any level.
  --agent-socket offers the SSH agent's answer socket, usually
  /run/guard-linux-agent/ask.sock, in a folder of root's any account may
  enter, where guard-ssh-agent, the proxy in front of a developer's SSH
  agent, asks for each connection whether the process that connected may
  use the agent. A process in no session may use it whole. From a session
  only ssh may, by its file alone: its digest the one recorded at root's
  path, in guardd-linux's own user namespace, untraced and loading no code
  others could change, whatever Yama's ptrace_scope and core dumps, since
  the keys never leave the agent; holding the connection it made itself,
  close-on-exec; and only to list keys and sign. Anything else from a
  session is refused under R-007. --agent-proxy names an account whose proxy
  it answers and the developer that proxy serves, by name or number, each
  looked up once at the start; it answers only about that developer's
  processes and root's, and any other account is refused as it connects.
  --agent-client names ssh's identity, NAME:file:/PATH:sha256:HEX with NAME
  ssh, recorded as a consumer's is; it binds to the agent alone, never to a
  key file.
  --agent-clients-file names a file of root's alone holding them, one a
  line, read at the start and again on SIGHUP, as the consumers file is.
  --agent-client-setgid says the installer has made ssh set-group-ID to a
  group no account holds: a session's ssh then uses the agent only while
  every thread holds its file's group, with no_new_privs and seccomp off,
  not dumpable, not on a nosuid mount, no loader variable glibc reads for
  a set-ID program, and fs.suid_dumpable 0. No process of its user can
  then attach to it, copy its descriptors or write its memory, its parent
  included, whatever Yama's ptrace_scope. Off unless given.
  --outside on, the default, loads Guard's own BPF programs at the start
  and pins them under /sys/fs/bpf/guard-linux, so that a session is refused
  a start outside itself that writes no file: the account's user manager's
  private socket (R-017), a tmux or screen server or an ssh master the
  session did not start (R-016), gpg-agent's SSH socket (R-007), and a TCP
  connection to a port this machine's SSH server listens on at any of its
  addresses (R-028), whatever path or address the session gives; the session
  bus, and a socket in a group that is as good as root, are told (R-017,
  R-027), the socket as good as root unless --root-sockets says otherwise. A
  restart keeps them, and the next start replaces them. Where the kernel
  lacks what they need, or Guard's cgroup hierarchy cannot be had,
  guardd-linux runs without them and says so loudly; --outside off takes
  them away. --session-bus refused refuses sessions the bus too; told by
  default, where Guard's bus proxy is not installed. --bus-proxy names that
  proxy's socket for each account, %U standing for its uid, as the installer
  gives it wherever it installs the proxy, /run/user/%U/guard-bus: a
  session's connection to its account's bus at its usual path,
  /run/user/UID/bus, is sent there instead, and the bus itself is refused to
  sessions by any other spelling. Off unless given.
  --open-flags on loads a program of Guard's that tells the daemon how each
  file is opened, for reading or for writing, which fanotify does not say. It
  refuses nothing and is asked only where a rule turns on it. off reads it
  from the opener's own system call instead, as is done wherever the kernel
  will not take the program: on a very busy machine that cannot always be
  read, and a session's open is then taken as a write. As --outside is
  unless given.
  --root-sockets says which sessions are refused a connection to a socket
  as good as root (R-027), one a container runtime, a virtual machine
  manager or a disk group's service listens on. told, the default,
  refuses it to no session but an exposed or a content one, where those
  kinds are on, and tells every other; scripts refuses it to an install or
  build script's session too, wherever it runs, and tells every other
  session; all refuses it to every session, a coding agent's, the probe's
  and a remote login's among them, and refuses them the container
  engines' own sockets too (R-017), so that they lose docker, podman, lxc
  and incus until it is changed. None of them refuses the developer or
  anything outside every session. Not with --outside off, which loads no
  program.
  --signals sets Guard's BPF program for R-033's signals, which loads with
  --outside on: a session's signal that makes a process outside it dump its
  memory, one of SIGQUIT, SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE, SIGSEGV,
  SIGXCPU, SIGXFSZ and SIGSYS, is let through and told with told, refused
  with refused, and not judged with off, which is the default; no other
  signal is ever refused, SIGTERM and SIGKILL among them. --attach sets the
  program for a session's attach to a process outside it, by ptrace,
  /proc/PID/mem, process_vm_readv, process_vm_writev, pidfd_getfd, a read of
  /proc/PID/syscall, /proc/PID/stack or /proc/PID/personality, or
  perf_event_open with sigtrap, which Yama alone judges otherwise: off by
  default, told to let it through and tell it, refused to refuse it.
  Both are off by default, and on only when asked for. Told is told for every
  kind of session, the remote, content and exposed kinds' included. A remote
  login is a session: where a program refuses, a thread dump (kill -3),
  jstack, jcmd or gdb -p of a process outside that login is refused to it
  too. A session can be refused its own process in three cases: a session's
  root not yet moved into it, whose session's cgroup exists already,
  signalling or attaching to a child it made before the move; a process
  whose first thread ended before the move; and a process whose cgroup these
  programs do not find, which is one past the 32 cgroup hierarchies they
  read, or moved at each of their four reads. A caller whose cgroup they do
  not find is let through unless the daemon's own record of it names its
  session; the log counts both, and the start warns where more than 32
  hierarchies are mounted. The program for --guard-signals finds a caller
  the same way. A session can still make a process outside it dump with no
  signal the signal program sees, by lowering its CPU or file-size limit,
  which makes the kernel raise SIGXCPU or SIGXFSZ in it when it passes the
  limit, or by routing a signal through the owner of a file, F_SETOWN with
  F_SETSIG, which another kernel hook judges; neither is judged, nor is a
  raise of another process's core limit. An older guardd-linux started over
  this one's pins does not know these two programs and leaves them in place
  until a reboot or --outside off.
  --input sets how a session's connection to a display, audio or
  accessibility server is judged (R-035), by the socket's bound name, which
  the same program that judges the session bus reads: the X server's, in a
  folder .X11-unix, a Wayland compositor's and PipeWire's, in an account's
  runtime folder, PulseAudio's native socket, in a folder pulse, and the
  accessibility bus, in a folder at-spi. Told by default: a session's
  connection is let through and told, once a minute for each session and
  socket; refused refuses it for every kind of session, since a program
  that runs a headed browser or a desktop test connects to these in
  ordinary work; off judges none. Only a server a process outside every
  session holds is named. What a real desktop binds is unverified, and a
  server that binds an abstract name, as an X server may, is not seen, nor
  is what a client says over a connection it is let make, nor a device
  node. With --outside off, none is judged.
  --history sets whether a session's write to the history a shell or a
  command keeps (R-100) is told: bash's, zsh's, sh's and fish's, and Python's,
  Node's, psql's, MySQL's, irb's, redis-cli's, sqlite3's, mongosh's and
  cqlsh's, by the names R-022 gives them. Told by default, once for each
  session and file, and never refused, since most interactive shells rewrite
  their history when they end; off tells none. A read of a history file is
  never told, and nothing outside a session is. Only an open that writes is
  told, which fanotify does not say, so it is read from the opening thread
  after the name matched, and an open whose access cannot be read is taken as
  a write. An unlink or a truncate by path is not seen. --traces (R-044)
  judges a history in /home or /root first, so with --traces refused, the
  default, or told this tell is made only for a history in another home, and
  with --traces off for each.
  --volumes sets how a session's use of a volume that is not the machine's
  own is judged (R-036): told by default, off judging none. A session's first
  write to, and first open of a file on, a volume is let through and told,
  once for each session, volume and act, as fanotify's notification group
  sees it; refused is not offered, since that group sees a write only after
  it is made, so Linux can tell a write to a volume and cannot refuse it. The
  marks follow the mount table, read about four times a second: a volume
  mounted is marked within that, and a use in the first quarter second is not
  seen; with --marks inodes there is no notification group, so none is told.
  A volume that holds the session's project is that session's own and is never
  judged for it. An open is told as an open, which a write also makes. A volume is a
  removable disk, where its disk says so (the removable attribute in sysfs,
  which many USB disks leave at 0), or where --volume names its mount point,
  which wins over the disk; or a share, known by its file system's type (NFS,
  SMB, sshfs, 9p, a virtual machine's shared folder). --volume-own names a
  mount point that is the developer's own, never judged whatever the disk or
  the type says; a mount point named by both is refused. A bind mount is
  judged as its device is, and a disk image mounted through a loop device
  reads as fixed, so it is judged only where --volume names it.
  --exec-by-fd sets Guard's BPF program for R-046, a session's run of a
  program from an open file, by /dev/fd/N, which fexecve and execveat of a
  descriptor give, or /proc/self/fd/N: told lets it through and tells it,
  refused refuses it, off, which is the default, judges none. A process
  outside every session, the developer's among them, is never judged, and
  container runtimes, which run outside every session, run programs from
  descriptors as ordinary work, so refused has to be asked for. A
  program mapped from an open file or from memory, a path that names a process
  by its number, and a run by name are not judged. Off by default because the
  program has not yet run in a virtual machine. Not with --outside off, which
  loads no program. --hidden-attributes sets Guard's BPF program for R-046's
  other act, a session's set of an extended attribute whose name begins user.
  and whose value is 256 bytes or more, a size at which an attribute can carry
  a payload, which is a proposal and no measurement: told lets it through and
  tells it, with the attribute's name and size and no file, since the hook
  gives none cheaply; off, which is the default, judges none. Refused is not
  offered, since the hook also carries setcap and every package install's
  attributes. security., system. and trusted. attributes are never judged, nor
  a process outside every session. Off by default for the same reason as
  --exec-by-fd; not with --outside off.
  --module-loads sets Guard's BPF program for R-047, a request by code from
  outside that the kernel load a module: a remote login's session, a
  listener's or content handler's child's and a package script's. Told lets
  it through and tells it, refused refuses it, so the program that asked may
  find the feature missing, off, which is the default, judges none. In a
  remote login refused also stops ordinary work, such as ss, which then shows
  less than there is, so run told first. A coding agent's session outside
  those, a CI step's and a process outside every session, root's among them,
  are never judged. A module already loaded, or built into the kernel, is not
  covered, nor is one the kernel asks for in a thread of its own, as its
  crypto layer does. Not with --outside off.
  --trace-programs sets what Guard's BPF programs for R-008 do with a
  session's change to a record of what happened: its times named, as touch
  -d and cp -p name them, its mode, its owner and its size, of the shells'
  and tools' history files in each home and of the system's logins and logs
  (/var/log/auth.log and the like, wtmp, btmp, lastlog, utmp), told with told,
  refused with refused, and not judged with off, which is the default; a
  plain touch, which names no time, is let through. A process outside every
  session is never judged. It loads the same group of programs as
  --guard-files and holds the records by their inodes, found again every five
  seconds, in the guard map, beside Guard's own files only if those are asked
  for too; a rename or a removal of a record is not judged by these programs.
  Off by default because the programs have not yet run in a virtual machine.
  Not with --outside off. --test-trace-place PATH makes a file a record for
  these programs, for a check's decoy, at most eight, so a check never
  touches a real log.
  --guard-files sets Guard's BPF programs for R-008 beyond the open: a
  session's removal, renaming and change of mode, owner or size of Guard's
  own files and folders, the folders above them too, which fanotify's open
  check does not see, is let through and told with told, refused with
  refused, and not judged with off, which is the default; a change of times
  alone is never refused. --guard-signals sets the program for a session's
  signal, any but 0, to a process running one of Guard's own programs: off
  by default, told to let it through and tell it, refused to refuse it. A
  process outside every session, the developer's among them, is never
  judged by either, so Guard can still be upgraded and removed. Both are
  off by default, and on only when asked for; the files' programs ask for the
  session's cgroup only for one of Guard's own files. Not with --outside off,
  which loads no program. Guard's files are surveyed at the start and
  every five seconds; one made in between is judged from the next survey.
  --traces sets R-044, refused unless given: a session's open for writing
  of a record of what happened, a shell's or a tool's history, a system
  log, the login records, a local mail store or a file that routes mail, is
  refused with refused, let through and told with told, and not judged with
  off. A session's removal of one, or its move away or over, is told, never
  undone, with told and with refused, and the notification group then
  reports deletions too. The known hosts are appended to in ordinary work,
  so only their removal is told. Every kind of session is judged, an
  agent's too, and nothing outside every session. File system marks are
  needed: with --marks inodes no open of one is seen.
  --system-secrets sets R-101, the files that hold the machine's own
  secrets, which only a session running as root can read: host keys,
  keytabs and Kerberos caches, the stores of sssd, samba and the KDC,
  WireGuard, IPsec and TLS keys, a Kubernetes node's keys, relay logins
  and mail spools, and the password files. refused, the default, refuses
  every session the keys and tells it the password files, which useradd,
  passwd and getent read by design; told tells every one and refuses none;
  off judges none. A process outside every session is never judged,
  recorded or slowed. A file on a tmpfs, such as a container's secrets, or
  in a folder a mount made later covers, is judged only where a mark
  reaches it.
  --session-tools sets whether a session's run of a program a table names is
  told (R-103): a prompt program such as zenity, pinentry or ssh-askpass, a
  program that captures the screen, the clipboard, sound or video, a password
  cracker, a cryptocurrency miner, a mail-sending program, and kmod, the one
  file insmod, modprobe, rmmod and lsmod are on current distributions
  (unverified here). Told by default, once for each session and program;
  off tells none; refused is not offered, since a name is not an identity.
  It judges the name of the file the kernel opens to run, a link followed, so
  a renamed or copied program is not told, nor anything a session does inside
  a process of its own. Tools that hide data in pictures, flood or load a
  service, guess sign-ins, let another machine use this one, rewrite code, forge
  a sign-in cookie, or stand between two machines
  or a person and a sign-in page are named too. It also tells, once for each
  session, what a command does by its arguments and its pipes: runs what
  another program fetches, decodes, unpacks, decrypts or cuts out of a file for
  it, is given code that decodes more, loads a dropped library or calls the
  system directly, pads a file, strips a dropped program or puts one among the
  system's, says it is a browser, has a database run a program, decides by the
  machine's uptime, decrypts with a key taken from the machine, hides a window,
  goes by a kernel thread's name, alters a dropped program's parts, rewrites
  its own script, takes a hidden lock, scrambles a file with a cipher of its
  own, covers a system program, changes the front or sign-in page of a site
  this machine serves, compiles a source file
  dropped in a shared temporary folder, clears a cron table or a unit's start,
  runs from such a folder ignoring a hangup, waits an hour or more, looks for a
  debugger, gives a file a set-ID bit, a capability, a time, another owner or
  every account's writing, changes its access list or the marks that lock it,
  sets the clock, asks a directory for an account, keeps the machine awake,
  stops a security program, gives programs that start later a loader variable or
  a PATH, or is a shell kept from saving its history. The command line is
  never recorded.
  --device-capture and --device-raw set Guard's BPF program for a session's
  open of a device node (R-102), which loads with --outside on where either is
  told or refused and is judged by the node's type and numbers, never its
  name, so a node made elsewhere with mknod is judged the same: an input
  (major 13), framebuffer (29), video4linux (81) or sound (116) device, or
  the miscellaneous major's uinput and uhid, by --device-capture, told by
  default, since a headed browser or a desktop test opens them as ordinary
  work, or refused to refuse them; and any block device, every SCSI generic
  node (/dev/sg*, major 21), NVMe's character nodes (/dev/nvme0, /dev/ng0n1,
  whose majors are read from /proc/devices once, when the program is made)
  and kernel memory and ports (/dev/mem, /dev/kmem, /dev/port), by
  --device-raw, refused by default for an open for writing and told for a
  read, told to tell both.
  A disk or memory written from a session is the one thing to do outside it:
  an agent flashing a card is refused, and run by the developer is not. Off
  judges none of its class, and with both off the program is not loaded. Not
  with --outside off. Not shown on a kernel: the verifier's taking it on 6.8
  and 7.0, the LSM form against the tracing form, the cost to every open.
  --bus-socket offers the bus proxy's answer socket, usually
  /run/guard-linux-bus/ask.sock, in a folder of root's any account may
  enter, where guard-bus-proxy, Guard's filtering proxy for the session
  bus, which each account runs as a user unit listening at
  /run/user/UID/guard-bus, asks about the processes that connect to it.
  Given, it also says the proxy is installed. It hears only a process in no
  session, about a process of the same account; --bus-account names an
  account whose proxy it hears, by name or number, each looked up once at
  the start, and any other account, root's among them, is refused as it
  connects, unread, so with none named it hears no one. Each refusal the
  proxy tells it is written under R-017, for the user manager, or R-018, at
  most five a minute for each session, whatever names it gives. A Secret
  Service call from a session passes only for a consumer bound by its file,
  holding the connection it made, whose items the file --secret-items-file
  names: root's alone, read at the start and again on SIGHUP, one NAME
  ATTRIBUTE=VALUE... a line, NAME a consumer's, an item that tool's when it
  has every attribute of one of its lines. With none mapped, every session
  is refused the Secret Service. Off unless given.
  --remote-sessions told or refused makes every SSH login a session of its
  own: its root is sshd's own process for the login, once its real and
  effective user are both the account's, or else the first program that
  process's fork runs as the account; a login as root, known by its login
  user ID, has each program sshd runs for it as a root, a session that is
  root, which is not contained. Told lets a refusal through and tells it,
  but those of R-008, R-013, R-016, R-017, R-018, R-027, R-028 and R-038,
  which stay refusals; refused refuses as in any session. Guard's BPF
  programs refuse in the kernel whatever the setting. With it on, the
  developer's own SSH work is a session, so sudo and polkit are refused
  there and Guard cannot be changed from it. Off by default: what an SSH
  login runs is the developer's, as before.
  --content-sessions told or refused makes what a program that handles
  untrusted content starts, that is not its own code, a session of its own:
  a browser, a mail or chat client, a viewer, or a mediator that opens files
  for a confined one. Each is named by its packaged files, --handler
  NAME=own:PATH for each of its own images and NAME=child:PATH for a program
  it may start that is no root, such as a browser's native messaging host,
  whose own runs are roots in turn; or NAME=mediator:PATH alone for a
  mediator, whose every exec, its own image again included, is a root, since
  its caller chooses what it runs. NAME groups one handler's lines, at most
  63 names. A PATH is taken only where it is its own real path, a program
  and not a script, root's alone down every folder, in a package's list of
  files, neither set-user- nor set-group-ID nor given capabilities, and of
  no package of a section whose programs run code they are given; never a
  shell, an interpreter, a general tool, a deputy that has a service run or
  schedule what it is given, the system's loader, a shared library or a
  multi-call program. Each image is its file at its path, by the device and
  inode the path names, read at the start and again where an exec there runs
  another file the path now names; an image that is not so is no own image,
  said loudly, but marks by its path all the same, so what it starts is a
  root. A handler's process that executes another handler's own image starts
  no session: that process is the other handler's; but not with a loader's
  or a toolkit's code-loading variable its handler was not started with, or
  with another value, or an environment too long to read whole, nor below a
  mediator, where it is a root; a mediator's image may be named by one line
  alone. In such a session what scripts read (R-022), an agent's start
  (R-012) and the sockets as good as root are refused, and every block is
  told to the developer. Told lets a refusal through and tells it, but those
  of R-008, R-013, R-016, R-017, R-018, R-027, R-028 and R-038. Off by
  default.
  --check-handler LINE judges one --handler line as the daemon would take
  it, its file among it, prints what it found and exits 0; or why not, and
  exits 3 where the line or its program is refused whatever the file, and
  1 where its file fails; the installer asks it of each line before it
  changes anything.
  --exposed-sessions told or refused makes what a process listening beyond
  loopback starts, that is not its own code, a session of its own. A
  listener is marked as it listens, by Guard's BPF program on the listen,
  and by a listing of what listens at the start, every --listing-interval-s
  seconds (60 unless given, from 1 to 86400) and when asked; only listeners
  in this machine's own network namespace, never PID 1, a user manager,
  sshd, or a system unit's own packaged program that is not an interpreter.
  A listener as root is marked too, and what it starts is a session that is
  root, which is not contained. Its own code keeps its mark: its file again,
  by device and inode, and for an interpreter its script. In such a session
  what scripts read (R-022) is not refused, an agent's start is (R-012), and
  so are the sockets as good as root. Told lets a refusal through and tells
  it, but those of R-008, R-013, R-016, R-017, R-018, R-027, R-028 and
  R-038. Where Guard's BPF programs do not run, listeners are marked by the
  listing alone, and the start says so. Off by default.
  --network told or on judges where a session's connections and sends go
  (R-023): each kind of session reaches its lists untold, its other
  destinations told or refused by its kind, this machine's listeners by who
  holds them, and its names only through Guard's forwarder, guard-dns, which
  runs as --network-dns-account (guard-dns unless given) on loopback from
  --network-dns-port (890 unless given) and asks this daemon, on
  --network-dns-socket (/run/guard/dns.sock unless given), to admit a listed
  name's addresses before it answers. --network-agents refused refuses an
  agent's other destinations, told by default; --network-remote says a
  remote login's, told by default. --network-host LIST=HOST adds a host to a
  list (anthropic, npm, pypi or crates); given again, another. Told lets
  each refusal through and records it as one that would have been made. Off
  by default while the layer is being built.
  Test only, never for real use: --test-admit LIST=ADDRESS admits ADDRESS
  for LIST at the start, for a day, and --test-admit-grace-s SECONDS gives
  each admission that grace past its time to live, not ten minutes.
  --path-lookalike judges a session's putting a file, a folder or a link
  named guard, guard-launch, guard-setup or git-credential-guard in a folder
  on the PATH that R-013 names, such as /usr/local/bin or ~/.local/bin, by
  an open for writing (refused at the open, the empty file it made removed)
  or, as R-013's are, a rename or a link seen after it is made, which
  fanotify cannot refuse (a file renamed or linked into place is held, so
  that no process may open or run it, and a link is removed): refused by
  default, told to let it through and tell it, once for each session and
  folder, where R-013 does not refuse it, off to leave it to R-013 alone. A
  folder on the PATH that R-013 does not name is not judged. Where marks
  see no write, as under --marks inodes, nothing is judged.
  --tripwire counts each session's different refusals, and those of every
  session inside it, and past --tripwire-threshold of them (5 unless
  given, 1 to 64) within --tripwire-window-s seconds (600 unless given, 1
  to 86400), or past --tripwire-day-threshold of them (20 unless given,
  the threshold to 64) within a day, the session trips once: told tells the
  developer, in the journal, the decision log and to guard; paused stops
  every process of the session too, until `sudo guard tripwire resume` from
  outside every session; stopped ends them. Told unless given.
  --disguise sets R-045, which tells and never refuses: a session's make or
  write of a file whose name holds a bidirectional control or a character
  that does not show, ends in a space, or is a dot name in /tmp, /var/tmp or
  /dev/shm, and its run of a program with a document's name, named like a
  system program in a place anyone can write, hidden in such a place, run
  from /dev/shm, a copy of a system program under another name or packed, is
  let through and told, at most 50 times for a session, the rest counted in
  the stats line. The file systems of /dev/shm, /tmp and /var/tmp are marked
  for program runs alone. Told unless given; off judges nothing and marks
  nothing.
  Test only, never for real use: --test-hold PREFIX:MICROS holds the
  decision on every open of a file under PREFIX that long,
  --test-agent-hold MILLIS holds each SSH agent question that long before
  it is judged, --test-guard-place PATH makes a file or folder Guard's
  own for --guard-files and --guard-signals, for a check's decoy,
  --test-system-place PATH makes a file a system secret of R-101's keys
  class, known by its inode, for a check's decoy, accounts:PATH one of its
  password files' class, and given again, another, and --test-refuse-socket PATH refuses sessions a socket
  bound to PATH under R-017, for a check's stand-in; given again, another.
  --test-tracing keeps the BPF programs on security functions as tracing
  programs where the kernel runs the bpf LSM, for a check to read the runs
  the kernel skips of them. --test-connector-buffer BYTES gives the process
  events connector's socket that small a buffer, from 4096 to 8388608, so a
  check can make it drop events; --test-pending-max N makes the BPF
  programs' pending map hold at most N stamps, from 16 to 65536, so a check
  can fill it.";

/// Which sessions the BPF programs refuse a connection to a socket as good
/// as root, and the container engines' own sockets (`--root-sockets`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RootSockets {
    /// Only the sessions of a kind whose switch is on and refuses them, the
    /// exposed or the content kind's; every other session is told.
    #[default]
    Told,
    /// Also an install or build script's session, wherever it runs; every
    /// other session is told.
    Scripts,
    /// Every session, whatever its kind.
    All,
}

impl RootSockets {
    /// The word `--root-sockets` takes for it.
    pub const fn name(self) -> &'static str {
        match self {
            RootSockets::Told => "told",
            RootSockets::Scripts => "scripts",
            RootSockets::All => "all",
        }
    }

    /// The setting a word names, if it names one.
    pub fn parse(word: &str) -> Option<RootSockets> {
        match word {
            "told" => Some(RootSockets::Told),
            "scripts" => Some(RootSockets::Scripts),
            "all" => Some(RootSockets::All),
            _ => None,
        }
    }
}

/// Which marks see the opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Marks {
    /// One mark on each file system that holds a home: every open there is
    /// seen, whatever its name or when its file was made.
    Filesystem,
    /// Marks on the credential folders and files alone, and on each home
    /// folder for the files directly in it.
    Inodes,
}

/// Which events of a session the decision log records beside its decisions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    /// What a rule decided, and each session's start.
    #[default]
    Decisions,
    /// And each program a session runs.
    Sessions,
    /// And each file a session opens under a home folder.
    All,
}

impl LogLevel {
    pub fn parse(s: &str) -> Result<LogLevel, String> {
        match s {
            "decisions" => Ok(LogLevel::Decisions),
            "sessions" => Ok(LogLevel::Sessions),
            "all" => Ok(LogLevel::All),
            other => Err(format!("--log-level is decisions, sessions or all, not {other:?}")),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            LogLevel::Decisions => "decisions",
            LogLevel::Sessions => "sessions",
            LogLevel::All => "all",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub mode: Mode,
    pub marks: Marks,
    pub roots: Vec<RootRule>,
    /// Credentials' own tools, each bound by its file.
    pub consumers: Vec<Consumer>,
    /// A file of root's alone holding more consumers (`consumers.rs`).
    pub consumers_file: Option<String>,
    /// Guard's own git helper, the one consumer judged as a set-group-ID
    /// helper (`binding::Binder::with_helper`).
    pub git_helper: Option<String>,
    /// A file of root's alone holding the canaries register (R-030,
    /// `canaries.rs`); none, canaries are off.
    pub canaries_register: Option<String>,
    /// Whether every program a session starts is given a core limit of 0.
    pub no_session_cores: bool,
    /// Run as the stand-in for a restart, not as the daemon
    /// (`daemon/stand_in.rs`).
    pub stand_in: bool,
    /// And as the one a stuck daemon starts before it ends itself, which ends
    /// once the next daemon judges (`cover.rs`).
    pub stand_in_for_stall: bool,
    /// Extra home folders; the rest come from `/etc/passwd`.
    pub homes: Vec<String>,
    /// Folders and files no session may open anything under (R-026), as
    /// given; the daemon adds each one's real path ([`with_real_paths`]).
    pub closed: Vec<String>,
    pub deadline: Duration,
    pub stats_every: Option<Duration>,
    pub run: Option<String>,
    /// Test only: hold the decision on opens under this prefix this long.
    pub test_hold: Option<(String, Duration)>,
    /// Where the control socket listens, if anywhere.
    pub control: Option<String>,
    /// Where the account socket listens, if it is offered.
    pub account_socket: Option<String>,
    /// The accounts the account socket answers, by name or number, each
    /// once; none answers no account.
    pub account_allow: Vec<String>,
    /// Where the polkit socket listens, if it is offered (`polkit.rs`).
    pub polkit_socket: Option<String>,
    /// Where the report socket listens, if it is offered.
    pub report_socket: Option<String>,
    /// The file each decision record is written to, if one is named.
    pub decision_log: Option<String>,
    /// Which events of a session are recorded beside its decisions.
    pub log_level: LogLevel,
    /// What a request of the analyser's that a session be paused does.
    pub analyser: control::hold::Setting,
    /// Where the SSH agent's answer socket listens, if it is offered.
    pub agent_socket: Option<String>,
    /// The proxies' accounts it answers, each with the developer it serves,
    /// by name or number.
    pub agent_proxies: Vec<(String, String)>,
    /// `ssh`'s identity, bound to the agent alone (`agent_ask.rs`).
    pub agent_clients: Vec<Consumer>,
    /// A file of root's alone holding more (`consumers.rs`).
    pub agent_clients_file: Option<String>,
    /// Whether `ssh` stands as itself only while its process holds the
    /// group its file is set-group-ID to (`binding::Binder::agent_facts`).
    pub agent_client_setgid: bool,
    /// Test only: hold each SSH agent question this long before judging it.
    pub test_agent_hold: Option<Duration>,
    /// Where the bus proxy's answer socket listens, if it is offered
    /// (`bus_ask.rs`). Given, the proxy is installed, and each account's
    /// listens at `bus_wire::proxy_socket(uid)`, where the BPF programs send
    /// a session's connection to the account's bus.
    pub bus_socket: Option<String>,
    /// The accounts whose proxy the answer socket hears, by name or number,
    /// each looked up once at the start; any other is refused unread.
    pub bus_accounts: Vec<String>,
    /// A file of root's alone mapping each consumer to the Secret Service
    /// items it owns (`secret_items.rs`).
    pub secret_items_file: Option<String>,
    /// The record of the files held under R-013 (`notes.rs`).
    pub held_file: String,
    /// Whether the BPF programs that refuse a session's starts outside
    /// itself are loaded (`outside/`).
    pub outside: bool,
    /// Whether the program that tells how each open is made is loaded
    /// (`outside/flags.rs`).
    pub open_flags: bool,
    /// The session bus's verdict for a session's connection.
    pub session_bus: crate::outside::record::Verdict,
    /// Which sessions are refused a connection to a socket as good as root
    /// (`--root-sockets`).
    pub root_sockets: RootSockets,
    /// Guard's bus proxy's path for each account, `%U` standing for its
    /// uid; none unless given.
    pub bus_proxy: Option<String>,
    /// How R-033's two programs are set: a session's dumping signal to a
    /// process outside it, and its attach to one, each off unless asked for
    /// (`outside/progs.rs`).
    pub signals: policy::footholds::Setting,
    pub attach: policy::footholds::Setting,
    /// How a session's connection to a display, audio or accessibility
    /// server is judged (R-035): told unless given, off judging none.
    pub input: policy::footholds::Setting,
    /// Whether a session's use of a removable disk or a share is told
    /// (R-036), and the mount points `--volume` and `--volume-own` name.
    pub volumes: crate::volumes::Config,
    /// How R-008's two programs for Guard's own files and programs are set:
    /// a session's removal, renaming and change of mode, owner or size of
    /// them, and its signal to one of them, each off unless given.
    pub guard_files: policy::footholds::Setting,
    pub guard_signals: policy::footholds::Setting,
    /// How R-046's program for a session's run of a program from an open
    /// file is set, off unless given.
    pub exec_by_fd: policy::footholds::Setting,
    /// How R-046's program for a session's set of a large `user.` attribute
    /// is set, off or told, off unless given.
    pub hidden_attributes: policy::footholds::Setting,
    /// How R-047's program for a request by code from outside that the kernel
    /// load a module is set, off unless given.
    pub module_loads: policy::footholds::Setting,
    /// How Guard's BPF programs for R-008 treat a session's change to a record
    /// of what happened, off unless given, and the files a check names as such.
    pub trace_programs: policy::footholds::Setting,
    pub test_trace_places: Vec<String>,
    /// Whether a session's run of a program a table names by its file's name
    /// is told (R-103): told unless given, off telling none. Never refused.
    pub session_tools: policy::footholds::Setting,
    /// How a session's open of a device node is judged (R-102): capture, input,
    /// video, sound and framebuffer devices and the nodes that inject input,
    /// told unless given; raw, disk devices and kernel memory, a write refused
    /// and a read told unless given. Either off judges none of its class, and
    /// with both off Guard's device program is not loaded.
    pub device_capture: policy::footholds::Setting,
    pub device_raw: policy::footholds::Setting,
    /// Test only: files and folders made Guard's own for those programs, for
    /// a check's decoys.
    pub test_guard_places: Vec<String>,
    /// How a session's putting a file named like Guard's command in a folder
    /// on the PATH is judged (R-038): refused unless `--path-lookalike`
    /// says otherwise.
    pub path_lookalike: policy::footholds::Setting,
    /// R-044, the records of what happened: refused unless given, so a
    /// session's open for writing of one is refused and its removal told;
    /// told lets the open through and tells it; off judges nothing.
    pub traces: policy::footholds::Setting,
    /// Whether a session's write to a history file is told (R-100): told
    /// unless given, off telling none.
    pub history: policy::records::History,
    /// Test only: names refused to sessions, for a check's stand-ins.
    pub test_refuse_sockets: Vec<String>,
    /// Test only: the programs on security functions kept as tracing
    /// programs where the kernel runs the bpf LSM.
    pub test_tracing: bool,
    /// Test only: the connector's socket buffer, in bytes, and the pending
    /// map's room, so a check can make a loss and an overflow happen.
    pub test_connector_buffer: Option<i32>,
    pub test_pending_max: Option<u32>,
    /// The remote kind's switch: off, as by default, so that what an SSH
    /// login runs is the developer's, as before; told or refused, a
    /// login's own sshd process
    /// is the root of a remote session.
    pub remote: policy::footholds::Setting,
    /// The content kind's switch: off, as by default, so that what a
    /// browser or a viewer starts is the developer's, as before; told or
    /// refused, what a handler named in
    /// `handlers` starts that is not its own code is the root of a content
    /// session.
    pub content: policy::footholds::Setting,
    /// The content handlers' images, `--handler NAME=own:PATH` and
    /// `NAME=child:PATH`, in the order given; none with the switch off.
    pub handlers: Vec<crate::content::Image>,
    /// The exposed kind's switch: off, as by default, so that what a
    /// listener starts is the developer's, as before; told or refused, what
    /// a process listening beyond loopback starts that is not its own code
    /// is the root of an exposed session.
    pub exposed: policy::footholds::Setting,
    /// How often the listing marks listeners while the exposed switch is
    /// on, for a socket handed over rather than listened.
    pub listing_interval: Duration,
    /// The network layer's switches and lists, its forwarder's account,
    /// first port and the socket it asks this daemon on.
    pub network: Network,
    /// The probing tripwire's setting, threshold and window: told, past
    /// 5 different refusals within 10 minutes, unless given.
    pub tripwire: policy::tripwire::Limits,
    /// R-045, told of a disguised name or program: told unless given off.
    pub disguise: policy::disguise::Setting,
    /// How R-101 judges the machine's own secrets: refused, the keys
    /// refused and the password files told, unless given.
    pub system_secrets: policy::footholds::Setting,
    /// Test only: files made R-101's keys, known by their inodes, for a
    /// check's decoys.
    pub test_system_places: Vec<String>,
}

/// The network layer's configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Network {
    pub switches: policy::net::Switches,
    /// Hosts added to a list, each by the list's name.
    pub hosts: Vec<(policy::net::List, String)>,
    pub dns_account: String,
    pub dns_port: u16,
    pub dns_socket: String,
    /// Test only: addresses admitted for a list at the start, for a day,
    /// as a check fills the admitted map itself; and an admission's grace in
    /// seconds, for a check to see one end.
    pub test_admit: Vec<(policy::net::List, std::net::IpAddr)>,
    pub test_grace: Option<u32>,
}

impl Network {
    /// Whether the layer is loaded: told or on.
    pub fn on(&self) -> bool {
        self.switches.network != policy::net::Switch::Off
    }

    /// Every host of `list`: those Guard ships, then those added, each in
    /// the lists' form, once.
    pub fn hosts_of(&self, list: policy::net::List) -> Vec<String> {
        let mut out: Vec<String> = list.hosts().iter().map(|h| (*h).to_owned()).collect();
        for (l, h) in &self.hosts {
            let h = policy::net::canonical(h);
            if *l == list && !out.contains(&h) {
                out.push(h);
            }
        }
        out
    }
}

impl Default for Network {
    fn default() -> Network {
        Network {
            switches: policy::net::Switches { network: policy::net::Switch::Off, ..policy::net::Switches::default() },
            hosts: Vec::new(),
            dns_account: DEFAULT_DNS_ACCOUNT.to_owned(),
            dns_port: DEFAULT_DNS_PORT,
            dns_socket: DEFAULT_DNS_SOCKET.to_owned(),
            test_admit: Vec::new(),
            test_grace: None,
        }
    }
}

/// Guard's forwarder's account, its first port on loopback, below 1024 so
/// that no session can bind it while the forwarder is down, and the socket
/// it asks this daemon on, each unless given (a plan).
pub const DEFAULT_DNS_ACCOUNT: &str = "guard-dns";
pub const DEFAULT_DNS_PORT: u16 = 890;
pub const DEFAULT_DNS_SOCKET: &str = "/run/guard/dns.sock";

/// A host as `--network-host` takes it: a name of letters, digits, hyphens
/// and dots, as a list holds it.
fn parse_host(v: &str) -> Result<(policy::net::List, String), String> {
    let (list, host) = v.split_once('=').ok_or_else(|| format!("--network-host is LIST=HOST, not {v:?}"))?;
    let l = policy::net::List::from_name(list).ok_or_else(|| format!("--network-host names no list {list:?}: anthropic, npm, pypi or crates"))?;
    let h = policy::net::canonical(host);
    if h.is_empty() || h.len() > 253 || h.split('.').any(|label| label.is_empty() || label.len() > 63 || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')) {
        return Err(format!("--network-host {host:?} is not a host's name"));
    }
    Ok((l, h))
}

/// The listing's interval unless `--listing-interval-s` gives one: a
/// minute.
pub const DEFAULT_LISTING_INTERVAL: Duration = Duration::from_secs(60);

/// The start's loud lines for the test-only flags given that change how the
/// BPF layer runs, each for checks alone, which `guard-setup.sh status` flags
/// as it flags `--test-tracing`.
pub fn test_flags_said(c: &Config) -> Vec<String> {
    let mut said = Vec::new();
    if let Some(n) = c.test_connector_buffer {
        said.push(format!(
            "TEST ONLY: --test-connector-buffer {n}: the process events connector's buffer is {n} bytes, so it drops events at the first burst and lineage is read again from /proc, which is for checks alone"
        ));
    }
    if let Some(n) = c.test_pending_max {
        said.push(format!(
            "TEST ONLY: --test-pending-max {n}: the BPF programs' pending map holds {n} stamps, so it fills and every process with no stamp is judged strict until lineage passes it, which is for checks alone"
        ));
    }
    said
}

/// Where the record of held files is kept unless `--held-file` names it.
pub const DEFAULT_HELD_FILE: &str = "/var/lib/guard-linux/held";

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Run(Box<Config>),
    Help,
    /// Ask the daemon at `socket` whether `pid` is in a session, as polkit's
    /// rule does, and print its answer (`polkit.rs`).
    PolkitAsk { pid: u32, socket: String },
    /// `--check-handler LINE`: judge one content handler's line as the
    /// daemon would take it, its file among it (`content::check_handler`),
    /// and stop; the installer asks it of each before it changes anything.
    CheckHandler(String),
}

/// The roots `--default-roots` adds: each way a coding agent is installed on
/// Linux, one a row in
/// `packaging/linux/agent-installs.tsv`, which the tests hold these to. A
/// native program goes by its file name, wherever it lies: `claude`, or
/// `claude.exe`, as Claude Code's npm package names it on every system. Only
/// Claude Code's own installer names its program by the version instead.
/// Codex's releases name theirs for the machine, `codex-x86_64-...`, and its
/// servers `codex-app-server` and the like. A script goes by the end of
/// its path in its package; `cli.js` is Claude Code's package from before it
/// held a native program. Any other program of one of these names is held
/// too, which costs it only what Guard refuses an agent.
///
/// A name other programs have goes by its folder: `copilot`, also AWS
/// Copilot's, by GitHub's package, its installer's folder in a home or its
/// Homebrew cask; `cline` by its npm package; Cursor's `agent` by the folder
/// of its versions, so that the editor, `cursor`, is no agent. Amazon Q's
/// `q` is not here: it runs `qchat`, which is the agent. Nor are
/// `kiro-cli-term` and `qterm`, which the developer's own shell runs in, or
/// `kiro`, the editor. Aider is a script in the `bin` of its own Python
/// environment, whether uv, pipx, pip or Homebrew made it.
pub const DEFAULT_ROOTS: [&str; 36] = [
    "claude_code:path:/**/claude/versions/*",
    "claude_code:file:claude",
    "claude_code:file:claude.exe",
    "claude_code:script:/node_modules/@anthropic-ai/claude-code/cli.js",
    "codex:script:/node_modules/@openai/codex/bin/codex.js",
    "codex:file:codex",
    "codex:file:codex-*",
    "gemini_cli:script:/gemini-cli/bundle/gemini.js",
    "gemini_cli:script:/node_modules/@google/gemini-cli/dist/index.js",
    "gemini_cli:script:/node_modules/@google/gemini-cli-a2a-server/dist/a2a-server.mjs",
    "gemini_cli:file:gemini",
    "copilot_cli:script:/node_modules/@github/copilot/npm-loader.js",
    "copilot_cli:path:/**/node_modules/@github/*/copilot",
    "copilot_cli:path:/**/.local/bin/copilot",
    "copilot_cli:path:/**/Caskroom/copilot-cli/*/copilot",
    "opencode:file:opencode",
    "opencode:file:opencode.exe",
    "cursor_agent:script:/.local/share/cursor-agent/versions/*/cursor-agent",
    "cursor_agent:script:/.local/share/cursor-agent/versions/*/index.js",
    "cursor_agent:script:/Caskroom/cursor-cli/*/dist-package/cursor-agent",
    "cursor_agent:script:/Caskroom/cursor-cli/*/dist-package/index.js",
    "aider:script:/bin/aider",
    "kiro_cli:file:kiro-cli",
    "kiro_cli:file:kiro-cli-chat",
    "kiro_cli:file:qchat",
    "cline:script:/node_modules/cline/bin/cline",
    "cline:script:/node_modules/cline/dist/cli.mjs",
    "cline:path:/**/node_modules/cline/bin/*",
    "cline:path:/**/node_modules/@cline/*/bin/cline",
    "openclaw:script:/node_modules/openclaw/openclaw.mjs",
    "openclaw:script:/node_modules/openclaw/dist/index.js",
    "openclaw:script:/node_modules/openclaw/dist/entry.js",
    "install_script:npm",
    "build_script:cargo",
    "build_script:python",
    "build_script:ruby",
];

pub const DEFAULT_DEADLINE: Duration = Duration::from_millis(1_000);

/// `--polkit-ask PID [--polkit-socket /abs]`, after `--polkit-ask`: the
/// process to ask about, and where to ask, and nothing else.
fn parse_polkit_ask(mut it: impl Iterator<Item = OsString>) -> Result<Command, String> {
    let pid = value(&mut it, "--polkit-ask")?;
    let pid: u32 = pid.parse().map_err(|_| format!("--polkit-ask needs a process ID, not {pid:?}"))?;
    let mut socket = None;
    while let Some(arg) = it.next() {
        match arg.to_str() {
            Some("--polkit-socket") => set_once(&mut socket, "--polkit-socket", polkit_socket(&mut it)?)?,
            _ => return Err(format!("--polkit-ask takes only --polkit-socket, not {arg:?}")),
        }
    }
    Ok(Command::PolkitAsk { pid, socket: socket.unwrap_or_else(|| crate::polkit::DEFAULT_SOCKET.to_owned()) })
}

/// `--polkit-socket`'s value: an absolute path to a socket.
fn polkit_socket(it: &mut impl Iterator<Item = OsString>) -> Result<String, String> {
    let v = value(it, "--polkit-socket")?;
    if !v.starts_with('/') || v.ends_with('/') {
        return Err(format!("--polkit-socket needs an absolute path to a socket, not {v:?}"));
    }
    Ok(v)
}

pub fn parse_args<I: IntoIterator<Item = OsString>>(args: I) -> Result<Command, String> {
    let mut args = args.into_iter().peekable();
    if args.peek().and_then(|a| a.to_str()) == Some("--polkit-ask") {
        args.next();
        return parse_polkit_ask(args);
    }
    if args.peek().and_then(|a| a.to_str()) == Some("--check-handler") {
        args.next();
        let rest: Vec<OsString> = args.collect();
        return match rest.as_slice() {
            [line] => Ok(Command::CheckHandler(line.to_string_lossy().into_owned())),
            _ => Err("--check-handler LINE judges one handler's line, so it must be the only argument".into()),
        };
    }
    let mut polkit_socket_at = None;
    let mut mode = None;
    let mut marks = None;
    let mut roots = Vec::new();
    let mut consumers = Vec::new();
    let mut consumers_file = None;
    let mut canaries_register = None;
    let mut held_file = None;
    let mut git_helper = None;
    let mut no_session_cores = false;
    let mut stand_in = false;
    let mut stand_in_for_stall = false;
    let mut test_tracing = false;
    let (mut test_connector_buffer, mut test_pending_max) = (None, None);
    let mut remote = None;
    let (mut content, mut handlers) = (None, Vec::new());
    let (mut exposed, mut listing_interval) = (None, None);
    let mut disguise: Option<policy::disguise::Setting> = None;
    let (mut network, mut net_agents, mut net_remote, mut net_hosts, mut dns_account, mut dns_port, mut dns_socket) = (None, None, None, Vec::new(), None, None, None);
    let (mut test_admit, mut test_grace) = (Vec::new(), None);
    let (mut trip_setting, mut trip_threshold, mut trip_window, mut trip_day) = (None, None, None, None);
    let mut homes = Vec::new();
    let mut closed: Vec<String> = Vec::new();
    let mut deadline = None;
    let mut stats_every = None;
    let mut run = None;
    let mut test_hold = None;
    let mut control: Option<Option<String>> = None;
    let mut account_socket = None;
    let mut account_allow: Vec<String> = Vec::new();
    let mut report_socket: Option<String> = None;
    let mut decision_log: Option<String> = None;
    let mut starts_file: Option<String> = None;
    let mut log_level: Option<LogLevel> = None;
    let mut analyser_action: Option<control::hold::Action> = None;
    let mut analyser_hold: Vec<String> = Vec::new();
    let mut analyser_per_day: Option<u32> = None;
    let mut agent_socket = None;
    let mut agent_proxies: Vec<(String, String)> = Vec::new();
    let mut agent_clients: Vec<Consumer> = Vec::new();
    let mut agent_clients_file = None;
    let mut agent_client_setgid = false;
    let mut test_agent_hold = None;
    let mut outside = None;
    let mut open_flags = None;
    let mut session_bus = None;
    let mut root_sockets = None;
    let mut bus_proxy = None;
    let (mut signals, mut attach) = (None, None);
    let mut input = None;
    let mut history = None;
    let (mut volumes, mut volume_list, mut volume_own): (Option<crate::volumes::Setting>, Vec<String>, Vec<String>) = (None, Vec::new(), Vec::new());
    let (mut guard_files, mut guard_signals) = (None, None);
    let (mut exec_by_fd, mut hidden_attributes) = (None, None);
    let mut module_loads = None;
    let mut trace_programs = None;
    let mut test_trace_places: Vec<String> = Vec::new();
    let mut session_tools = None;
    let (mut device_capture, mut device_raw) = (None, None);
    let mut test_guard_places: Vec<String> = Vec::new();
    let mut path_lookalike = None;
    let mut traces = None;
    let mut system_secrets = None;
    let mut test_system_places: Vec<String> = Vec::new();
    let mut test_refuse_sockets = Vec::new();
    let mut bus_socket = None;
    let mut bus_accounts: Vec<String> = Vec::new();
    let mut secret_items_file = None;
    let mut it = args;
    while let Some(arg) = it.next() {
        let arg = arg.into_string().map_err(|a| format!("argument {a:?} is not UTF-8"))?;
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--enforce" | "--observe" => {
                let m = if arg == "--enforce" { Mode::Enforce } else { Mode::Observe };
                if mode.replace(m).is_some() {
                    return Err("give exactly one of --enforce and --observe".into());
                }
            }
            "--marks" => {
                let m = match value(&mut it, "--marks")?.as_str() {
                    "filesystem" => Marks::Filesystem,
                    "inodes" => Marks::Inodes,
                    other => return Err(format!("--marks is filesystem or inodes, not {other:?}")),
                };
                set_once(&mut marks, "--marks", m)?;
            }
            "--root" => roots.push(parse_root(&value(&mut it, "--root")?)?),
            "--default-roots" => {
                for r in DEFAULT_ROOTS {
                    roots.push(parse_root(r)?);
                }
            }
            "--consumer" => consumers.push(parse_consumer(&value(&mut it, "--consumer")?)?),
            "--stand-in" => {
                if stand_in {
                    return Err("--stand-in given twice".into());
                }
                stand_in = true;
            }
            crate::cover::FLAG => {
                if stand_in {
                    return Err(format!("{} given twice, or beside --stand-in", crate::cover::FLAG));
                }
                (stand_in, stand_in_for_stall) = (true, true);
            }
            "--no-session-cores" => {
                if no_session_cores {
                    return Err("--no-session-cores given twice".into());
                }
                no_session_cores = true;
            }
            "--consumers-file" => {
                let v = value(&mut it, "--consumers-file")?;
                if !crate::binding::plain(&v) {
                    return Err(format!("--consumers-file needs a plain absolute path to a file, not {v:?}"));
                }
                set_once(&mut consumers_file, "--consumers-file", v)?;
            }
            "--canaries-register" => {
                let v = value(&mut it, "--canaries-register")?;
                if !crate::binding::plain(&v) {
                    return Err(format!("--canaries-register needs a plain absolute path to a file, not {v:?}"));
                }
                set_once(&mut canaries_register, "--canaries-register", v)?;
            }
            "--held-file" => {
                let v = value(&mut it, "--held-file")?;
                if !crate::binding::plain(&v) {
                    return Err(format!("--held-file needs a plain absolute path to a file, not {v:?}"));
                }
                set_once(&mut held_file, "--held-file", v)?;
            }
            // Read before this, in `starts.rs`.
            crate::starts::FLAG => {
                let v = value(&mut it, crate::starts::FLAG)?;
                if !crate::binding::plain(&v) {
                    return Err(format!("{} needs a plain absolute path to a file, not {v:?}", crate::starts::FLAG));
                }
                set_once(&mut starts_file, crate::starts::FLAG, v)?;
            }
            "--git-helper" => {
                let v = value(&mut it, "--git-helper")?;
                if !crate::binding::plain(&v) {
                    return Err(format!("--git-helper needs a plain absolute path to a file, not {v:?}"));
                }
                set_once(&mut git_helper, "--git-helper", v)?;
            }
            "--home" => {
                let h = value(&mut it, "--home")?;
                if !h.starts_with('/') {
                    return Err(format!("--home needs an absolute path, not {h:?}"));
                }
                homes.push(h);
            }
            "--closed" => {
                let c = parse_closed(&value(&mut it, "--closed")?)?;
                if !closed.contains(&c) {
                    closed.push(c);
                }
            }
            "--deadline-ms" => {
                let v = value(&mut it, "--deadline-ms")?;
                let ms: u64 = v.parse().map_err(|_| format!("--deadline-ms {v:?} is not a whole number"))?;
                if !(10..=10_000).contains(&ms) {
                    return Err(format!("--deadline-ms {ms} is not between 10 and 10000"));
                }
                set_once(&mut deadline, "--deadline-ms", Duration::from_millis(ms))?;
            }
            "--stats-every" => {
                let v = value(&mut it, "--stats-every")?;
                let s: u64 = v.parse().map_err(|_| format!("--stats-every {v:?} is not a whole number"))?;
                if s == 0 {
                    return Err("--stats-every needs at least one second".into());
                }
                set_once(&mut stats_every, "--stats-every", Duration::from_secs(s))?;
            }
            "--run" => {
                let v = value(&mut it, "--run")?;
                if v.trim().is_empty() {
                    return Err("--run needs a non-empty id".into());
                }
                set_once(&mut run, "--run", v)?;
            }
            "--control" => {
                let v = value(&mut it, "--control")?;
                if !v.starts_with('/') || v.ends_with('/') {
                    return Err(format!("--control needs an absolute path to a socket, not {v:?}"));
                }
                set_once(&mut control, "--control or --no-control", Some(v))?;
            }
            "--no-control" => set_once(&mut control, "--control or --no-control", None)?,
            "--account-socket" => {
                let v = value(&mut it, "--account-socket")?;
                if !v.starts_with('/') || v.ends_with('/') {
                    return Err(format!("--account-socket needs an absolute path to a socket, not {v:?}"));
                }
                set_once(&mut account_socket, "--account-socket", v)?;
            }
            "--report-socket" => {
                let v = value(&mut it, "--report-socket")?;
                if !v.starts_with('/') || v.ends_with('/') {
                    return Err(format!("--report-socket needs an absolute path to a socket, not {v:?}"));
                }
                set_once(&mut report_socket, "--report-socket", v)?;
            }
            "--decision-log" => {
                let v = value(&mut it, "--decision-log")?;
                if !v.starts_with('/') || v.ends_with('/') {
                    return Err(format!("--decision-log needs an absolute path to a file, not {v:?}"));
                }
                set_once(&mut decision_log, "--decision-log", v)?;
            }
            "--analyser-action" => {
                let v = value(&mut it, "--analyser-action")?;
                let a = control::hold::Action::parse(&v).ok_or_else(|| format!("--analyser-action is off, told or paused, not {v:?}"))?;
                set_once(&mut analyser_action, "--analyser-action", a)?;
            }
            "--analyser-hold" => analyser_hold.push(value(&mut it, "--analyser-hold")?),
            "--analyser-per-day" => {
                let v = value(&mut it, "--analyser-per-day")?;
                let n: u32 = v.parse().map_err(|_| format!("--analyser-per-day {v:?} is not a whole number"))?;
                set_once(&mut analyser_per_day, "--analyser-per-day", n)?;
            }
            "--log-level" => {
                let v = value(&mut it, "--log-level")?;
                set_once(&mut log_level, "--log-level", LogLevel::parse(&v)?)?;
            }
            "--account-allow" => {
                let a = parse_account(&value(&mut it, "--account-allow")?)?;
                if !account_allow.contains(&a) {
                    account_allow.push(a);
                }
            }
            "--agent-socket" => {
                let v = value(&mut it, "--agent-socket")?;
                if !v.starts_with('/') || v.ends_with('/') {
                    return Err(format!("--agent-socket needs an absolute path to a socket, not {v:?}"));
                }
                set_once(&mut agent_socket, "--agent-socket", v)?;
            }
            "--agent-proxy" => {
                let v = value(&mut it, "--agent-proxy")?;
                let (proxy, developer) = v.split_once(':').ok_or_else(|| format!("--agent-proxy {v:?} is not ACCOUNT:DEVELOPER"))?;
                let pair = (parse_agent_account(proxy, "--agent-proxy")?, parse_agent_account(developer, "--agent-proxy")?);
                if pair.0 == pair.1 {
                    return Err(format!("--agent-proxy {v:?}: a proxy runs as an account of its own, not the developer's"));
                }
                if !agent_proxies.contains(&pair) {
                    agent_proxies.push(pair);
                }
            }
            "--agent-client" => {
                let c = parse_agent_client(&value(&mut it, "--agent-client")?)?;
                if !agent_clients.contains(&c) {
                    agent_clients.push(c);
                }
            }
            "--agent-clients-file" => {
                let v = value(&mut it, "--agent-clients-file")?;
                if !crate::binding::plain(&v) {
                    return Err(format!("--agent-clients-file needs a plain absolute path to a file, not {v:?}"));
                }
                set_once(&mut agent_clients_file, "--agent-clients-file", v)?;
            }
            "--agent-client-setgid" => {
                if agent_client_setgid {
                    return Err("--agent-client-setgid is given more than once".to_owned());
                }
                agent_client_setgid = true;
            }
            "--bus-socket" => {
                let v = value(&mut it, "--bus-socket")?;
                if !v.starts_with('/') || v.ends_with('/') {
                    return Err(format!("--bus-socket needs an absolute path to a socket, not {v:?}"));
                }
                set_once(&mut bus_socket, "--bus-socket", v)?;
            }
            "--bus-account" => {
                let a = parse_agent_account(&value(&mut it, "--bus-account")?, "--bus-account")?;
                if bus_accounts.contains(&a) {
                    return Err(format!("--bus-account {a} is given twice"));
                }
                bus_accounts.push(a);
            }
            "--secret-items-file" => {
                let v = value(&mut it, "--secret-items-file")?;
                if !crate::binding::plain(&v) {
                    return Err(format!("--secret-items-file needs a plain absolute path to a file, not {v:?}"));
                }
                set_once(&mut secret_items_file, "--secret-items-file", v)?;
            }
            "--test-hold" => {
                let v = value(&mut it, "--test-hold")?;
                set_once(&mut test_hold, "--test-hold", parse_hold(&v)?)?;
            }
            "--polkit-socket" => set_once(&mut polkit_socket_at, "--polkit-socket", polkit_socket(&mut it)?)?,
            "--test-agent-hold" => {
                let v = value(&mut it, "--test-agent-hold")?;
                let ms: u64 = v.parse().map_err(|_| format!("--test-agent-hold {v:?} is not a whole number of milliseconds"))?;
                if !(1..=3_000).contains(&ms) {
                    return Err(format!("--test-agent-hold {ms} is not between 1 and 3000"));
                }
                set_once(&mut test_agent_hold, "--test-agent-hold", Duration::from_millis(ms))?;
            }
            "--outside" => {
                let on = match value(&mut it, "--outside")?.as_str() {
                    "on" => true,
                    "off" => false,
                    other => return Err(format!("--outside is on or off, not {other:?}")),
                };
                set_once(&mut outside, "--outside", on)?;
            }
            "--open-flags" => {
                let on = match value(&mut it, "--open-flags")?.as_str() {
                    "on" => true,
                    "off" => false,
                    other => return Err(format!("--open-flags is on or off, not {other:?}")),
                };
                set_once(&mut open_flags, "--open-flags", on)?;
            }
            "--session-bus" => {
                use crate::outside::record::Verdict;
                let v = match value(&mut it, "--session-bus")?.as_str() {
                    "told" => Verdict::Told,
                    "refused" => Verdict::Refused,
                    other => return Err(format!("--session-bus is told or refused, not {other:?}")),
                };
                set_once(&mut session_bus, "--session-bus", v)?;
            }
            "--root-sockets" => {
                let v = value(&mut it, "--root-sockets")?;
                let s = RootSockets::parse(&v).ok_or_else(|| format!("--root-sockets is told, scripts or all, not {:?}", v.chars().take(24).collect::<String>()))?;
                set_once(&mut root_sockets, "--root-sockets", s)?;
            }
            "--signals" => {
                let v = value(&mut it, "--signals")?;
                let s = policy::footholds::Setting::parse(&v).ok_or_else(|| format!("--signals is off, told or refused, not {v:?}"))?;
                set_once(&mut signals, "--signals", s)?;
            }
            "--guard-files" => {
                let v = value(&mut it, "--guard-files")?;
                let s = policy::footholds::Setting::parse(&v).ok_or_else(|| format!("--guard-files is off, told or refused, not {:?}", v.chars().take(24).collect::<String>()))?;
                set_once(&mut guard_files, "--guard-files", s)?;
            }
            "--guard-signals" => {
                let v = value(&mut it, "--guard-signals")?;
                let s = policy::footholds::Setting::parse(&v).ok_or_else(|| format!("--guard-signals is off, told or refused, not {:?}", v.chars().take(24).collect::<String>()))?;
                set_once(&mut guard_signals, "--guard-signals", s)?;
            }
            "--exec-by-fd" => {
                let v = value(&mut it, "--exec-by-fd")?;
                let s = policy::footholds::Setting::parse(&v).ok_or_else(|| format!("--exec-by-fd is off, told or refused, not {:?}", v.chars().take(24).collect::<String>()))?;
                set_once(&mut exec_by_fd, "--exec-by-fd", s)?;
            }
            "--module-loads" => {
                let v = value(&mut it, "--module-loads")?;
                let s = policy::footholds::Setting::parse(&v).ok_or_else(|| format!("--module-loads is off, told or refused, not {:?}", v.chars().take(24).collect::<String>()))?;
                set_once(&mut module_loads, "--module-loads", s)?;
            }
            "--hidden-attributes" => {
                let v = value(&mut it, "--hidden-attributes")?;
                let s = match policy::footholds::Setting::parse(&v) {
                    Some(policy::footholds::Setting::Refused) => {
                        return Err("--hidden-attributes is off or told, never refused: the hook it is on also carries setcap and package installs".into());
                    }
                    Some(s) => s,
                    None => return Err(format!("--hidden-attributes is off or told, not {:?}", v.chars().take(24).collect::<String>())),
                };
                set_once(&mut hidden_attributes, "--hidden-attributes", s)?;
            }
            "--trace-programs" => {
                let v = value(&mut it, "--trace-programs")?;
                let s = policy::footholds::Setting::parse(&v).ok_or_else(|| format!("--trace-programs is off, told or refused, not {:?}", v.chars().take(24).collect::<String>()))?;
                set_once(&mut trace_programs, "--trace-programs", s)?;
            }
            "--test-trace-place" => {
                let v = value(&mut it, "--test-trace-place")?;
                if !crate::binding::plain(&v) || v.len() > crate::outside::tables::NAME_MAX || test_trace_places.len() >= crate::outside::places::TEST_PLACES_MAX {
                    return Err("--test-trace-place needs a plain absolute path, at most eight of them".into());
                }
                test_trace_places.push(v);
            }
            "--system-secrets" => {
                let v = value(&mut it, "--system-secrets")?;
                let s = policy::footholds::Setting::parse(&v).ok_or_else(|| format!("--system-secrets is off, told or refused, not {:?}", v.chars().take(24).collect::<String>()))?;
                set_once(&mut system_secrets, "--system-secrets", s)?;
            }
            "--test-system-place" => {
                let v = value(&mut it, "--test-system-place")?;
                let path = v.strip_prefix(crate::system_secrets::ACCOUNTS_PREFIX).unwrap_or(&v);
                if !crate::binding::plain(path) || v.len() > crate::outside::tables::NAME_MAX || test_system_places.len() >= policy::system::MAX_TEST_PLACES {
                    return Err("--test-system-place needs a plain absolute path, or accounts: and one, at most eight of them".into());
                }
                test_system_places.push(v);
            }
            "--session-tools" => {
                let v = value(&mut it, "--session-tools")?;
                let s = match policy::footholds::Setting::parse(&v) {
                    Some(s) if s != policy::footholds::Setting::Refused => s,
                    _ => return Err(format!("--session-tools is off or told, not {:?}: a program's name is not its identity, so it is only told", v.chars().take(24).collect::<String>())),
                };
                set_once(&mut session_tools, "--session-tools", s)?;
            }
            "--device-capture" => {
                let v = value(&mut it, "--device-capture")?;
                let s = policy::footholds::Setting::parse(&v).ok_or_else(|| format!("--device-capture is off, told or refused, not {:?}", v.chars().take(24).collect::<String>()))?;
                set_once(&mut device_capture, "--device-capture", s)?;
            }
            "--device-raw" => {
                let v = value(&mut it, "--device-raw")?;
                let s = policy::footholds::Setting::parse(&v).ok_or_else(|| format!("--device-raw is off, told or refused, not {:?}", v.chars().take(24).collect::<String>()))?;
                set_once(&mut device_raw, "--device-raw", s)?;
            }
            "--test-guard-place" => {
                let v = value(&mut it, "--test-guard-place")?;
                if !crate::binding::plain(&v) || v.len() > crate::outside::tables::NAME_MAX || test_guard_places.len() >= crate::outside::places::TEST_PLACES_MAX {
                    return Err("--test-guard-place needs a plain absolute path, at most eight of them".into());
                }
                test_guard_places.push(v);
            }
            "--attach" => {
                let v = value(&mut it, "--attach")?;
                let s = policy::footholds::Setting::parse(&v).ok_or_else(|| format!("--attach is off, told or refused, not {v:?}"))?;
                set_once(&mut attach, "--attach", s)?;
            }
            "--input" => {
                let v = value(&mut it, "--input")?;
                let s = policy::footholds::Setting::parse(&v).ok_or_else(|| format!("--input is off, told or refused, not {v:?}"))?;
                set_once(&mut input, "--input", s)?;
            }
            "--history" => {
                let v = value(&mut it, "--history")?;
                let s = policy::records::History::parse(&v).ok_or_else(|| {
                    if v == "refused" {
                        "--history is off or told, not refused: most interactive shells rewrite their history when they end, so a refusal would break the shell".to_owned()
                    } else {
                        format!("--history is off or told, not {v:?}")
                    }
                })?;
                set_once(&mut history, "--history", s)?;
            }
            "--volumes" => {
                let v = value(&mut it, "--volumes")?;
                let s = crate::volumes::Setting::parse(&v).ok_or_else(|| {
                    if v == "refused" {
                        "--volumes is off or told, not refused: fanotify's notification group sees a write only after it is made, so Linux can tell a write to a volume and cannot refuse it".to_owned()
                    } else {
                        format!("--volumes is off or told, not {v:?}")
                    }
                })?;
                set_once(&mut volumes, "--volumes", s)?;
            }
            "--volume" | "--volume-own" => {
                let v = value(&mut it, &arg)?;
                if !crate::binding::plain(&v) || v.len() > crate::volumes::MOUNT_MAX {
                    return Err(format!("{arg} needs the plain absolute path of a mount point, at most {} bytes, not {v:?}", crate::volumes::MOUNT_MAX));
                }
                let list = if arg == "--volume" { &mut volume_list } else { &mut volume_own };
                if list.contains(&v) {
                    return Err(format!("{arg} names {v:?} twice"));
                }
                list.push(v);
            }
            "--path-lookalike" => {
                let v = value(&mut it, "--path-lookalike")?;
                let s = policy::footholds::Setting::parse(&v).ok_or_else(|| format!("--path-lookalike is off, told or refused, not {v:?}"))?;
                set_once(&mut path_lookalike, "--path-lookalike", s)?;
            }
            "--traces" => {
                let v = value(&mut it, "--traces")?;
                let s = policy::footholds::Setting::parse(&v).ok_or_else(|| format!("--traces is off, told or refused, not {v:?}"))?;
                set_once(&mut traces, "--traces", s)?;
            }
            "--bus-proxy" => {
                let v = value(&mut it, "--bus-proxy")?;
                // The longest uid, ten digits, in place of %U, must still fit
                // a socket's name.
                let longest = v.replace("%U", "4294967295");
                if !crate::binding::plain(&v.replace("%U", "0")) || longest.len() > crate::outside::tables::NAME_MAX {
                    return Err(format!("--bus-proxy needs a plain absolute path a socket can be bound to, %U for the account, not {v:?}"));
                }
                set_once(&mut bus_proxy, "--bus-proxy", v)?;
            }
            "--test-refuse-socket" => {
                let v = value(&mut it, "--test-refuse-socket")?;
                if !crate::binding::plain(&v) || v.len() > crate::outside::tables::NAME_MAX {
                    return Err(format!("--test-refuse-socket needs a plain absolute path a socket can be bound to, not {v:?}"));
                }
                test_refuse_sockets.push(v);
            }
            "--test-connector-buffer" => {
                let v = value(&mut it, "--test-connector-buffer")?;
                let n: i32 = v.parse().map_err(|_| format!("--test-connector-buffer {v:?} is not a whole number of bytes"))?;
                if !(4096..=8 << 20).contains(&n) {
                    return Err(format!("--test-connector-buffer {n} is not between 4096 and 8388608"));
                }
                set_once(&mut test_connector_buffer, "--test-connector-buffer", n)?;
            }
            "--test-pending-max" => {
                let v = value(&mut it, "--test-pending-max")?;
                let n: u32 = v.parse().map_err(|_| format!("--test-pending-max {v:?} is not a whole number"))?;
                if !(16..=65_536).contains(&n) {
                    return Err(format!("--test-pending-max {n} is not between 16 and 65536"));
                }
                set_once(&mut test_pending_max, "--test-pending-max", n)?;
            }
            "--remote-sessions" => {
                let v = value(&mut it, "--remote-sessions")?;
                let s = policy::footholds::Setting::parse(&v).ok_or_else(|| format!("--remote-sessions is off, told or refused, not {v:?}"))?;
                set_once(&mut remote, "--remote-sessions", s)?;
            }
            "--content-sessions" => {
                let v = value(&mut it, "--content-sessions")?;
                let s = policy::footholds::Setting::parse(&v).ok_or_else(|| format!("--content-sessions is off, told or refused, not {v:?}"))?;
                set_once(&mut content, "--content-sessions", s)?;
            }
            "--handler" => {
                let v = value(&mut it, "--handler")?;
                handlers.push(crate::content::parse_handler(&v)?);
            }
            "--exposed-sessions" => {
                let v = value(&mut it, "--exposed-sessions")?;
                let s = policy::footholds::Setting::parse(&v).ok_or_else(|| format!("--exposed-sessions is off, told or refused, not {v:?}"))?;
                set_once(&mut exposed, "--exposed-sessions", s)?;
            }
            "--network" => {
                let v = value(&mut it, "--network")?;
                let s = match v.as_str() {
                    "off" => policy::net::Switch::Off,
                    "told" => policy::net::Switch::Told,
                    "on" => policy::net::Switch::On,
                    _ => return Err(format!("--network is off, told or on, not {v:?}")),
                };
                set_once(&mut network, "--network", s)?;
            }
            "--network-agents" => {
                let v = value(&mut it, "--network-agents")?;
                let refused = match v.as_str() {
                    "told" => false,
                    "refused" => true,
                    _ => return Err(format!("--network-agents is told or refused, not {v:?}")),
                };
                set_once(&mut net_agents, "--network-agents", refused)?;
            }
            "--network-remote" => {
                let v = value(&mut it, "--network-remote")?;
                let s = match v.as_str() {
                    "off" => policy::net::Switch::Off,
                    "told" => policy::net::Switch::Told,
                    "refused" => policy::net::Switch::On,
                    _ => return Err(format!("--network-remote is off, told or refused, not {v:?}")),
                };
                set_once(&mut net_remote, "--network-remote", s)?;
            }
            "--network-host" => {
                let v = value(&mut it, "--network-host")?;
                net_hosts.push(parse_host(&v)?);
            }
            "--network-dns-account" => {
                let v = value(&mut it, "--network-dns-account")?;
                if v.is_empty() || v.len() > 32 || !v.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
                    return Err(format!("--network-dns-account {v:?} is not an account's name"));
                }
                set_once(&mut dns_account, "--network-dns-account", v)?;
            }
            "--network-dns-port" => {
                let v = value(&mut it, "--network-dns-port")?;
                let p: u16 = v.parse().map_err(|_| format!("--network-dns-port {v:?} is not a port"))?;
                // Below 1024, with room for the forwarder's ports, so that no
                // account but root may bind one while the forwarder is down.
                if p == 0 || p > 1024 - 16 || p == 53 {
                    return Err(format!("--network-dns-port {p} is not below 1024 with room for the forwarder's ports after it, where no account but root may bind one, or is DNS's own"));
                }
                set_once(&mut dns_port, "--network-dns-port", p)?;
            }
            "--network-dns-socket" => {
                let v = value(&mut it, "--network-dns-socket")?;
                if !v.starts_with('/') {
                    return Err(format!("--network-dns-socket {v:?} is not an absolute path"));
                }
                set_once(&mut dns_socket, "--network-dns-socket", v)?;
            }
            "--test-admit" => {
                let v = value(&mut it, "--test-admit")?;
                let (list, addr) = v.split_once('=').ok_or_else(|| format!("--test-admit is LIST=ADDRESS, not {v:?}"))?;
                let l = policy::net::List::from_name(list).ok_or_else(|| format!("--test-admit names no list {list:?}"))?;
                test_admit.push((l, addr.parse().map_err(|_| format!("--test-admit {addr:?} is not an address"))?));
            }
            "--test-admit-grace-s" => {
                let v = value(&mut it, "--test-admit-grace-s")?;
                let s: u32 = v.parse().map_err(|_| format!("--test-admit-grace-s {v:?} is not a whole number of seconds"))?;
                set_once(&mut test_grace, "--test-admit-grace-s", s)?;
            }
            "--tripwire" => {
                let v = value(&mut it, "--tripwire")?;
                let s = policy::tripwire::Setting::parse(&v).ok_or_else(|| format!("--tripwire is off, told, paused or stopped, not {v:?}"))?;
                set_once(&mut trip_setting, "--tripwire", s)?;
            }
            "--tripwire-threshold" => {
                let v = value(&mut it, "--tripwire-threshold")?;
                let n: u32 = v.parse().map_err(|_| format!("--tripwire-threshold {v:?} is not a whole number of refusals"))?;
                set_once(&mut trip_threshold, "--tripwire-threshold", n)?;
            }
            "--tripwire-window-s" => {
                let v = value(&mut it, "--tripwire-window-s")?;
                let s: u64 = v.parse().map_err(|_| format!("--tripwire-window-s {v:?} is not a whole number of seconds"))?;
                set_once(&mut trip_window, "--tripwire-window-s", Duration::from_secs(s))?;
            }
            "--tripwire-day-threshold" => {
                let v = value(&mut it, "--tripwire-day-threshold")?;
                let n: u32 = v.parse().map_err(|_| format!("--tripwire-day-threshold {v:?} is not a whole number of refusals"))?;
                set_once(&mut trip_day, "--tripwire-day-threshold", n)?;
            }
            "--disguise" => {
                let v = value(&mut it, "--disguise")?;
                let s = policy::disguise::Setting::parse(&v).ok_or_else(|| format!("--disguise is off or told, not {v:?}"))?;
                set_once(&mut disguise, "--disguise", s)?;
            }
            "--listing-interval-s" => {
                let v = value(&mut it, "--listing-interval-s")?;
                let s: u64 = v.parse().map_err(|_| format!("--listing-interval-s {v:?} is not a whole number of seconds"))?;
                if !(1..=86_400).contains(&s) {
                    return Err(format!("--listing-interval-s {s} is not between 1 and 86400"));
                }
                set_once(&mut listing_interval, "--listing-interval-s", Duration::from_secs(s))?;
            }
            "--test-tracing" => {
                if test_tracing {
                    return Err("--test-tracing given twice".into());
                }
                test_tracing = true;
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    let mode = mode.ok_or("give --enforce or --observe; there is no default mode")?;
    if roots.is_empty() {
        return Err("no --root and no --default-roots: guardd-linux would recognise no session".into());
    }
    if !account_allow.is_empty() && account_socket.is_none() {
        return Err("--account-allow names whom the account socket answers; give --account-socket too".into());
    }
    if !agent_proxies.is_empty() && agent_socket.is_none() {
        return Err("--agent-proxy names whom the SSH agent's answer socket answers; give --agent-socket too".into());
    }
    if secret_items_file.is_some() && bus_socket.is_none() {
        return Err("--secret-items-file names the items the bus proxy's answer socket lets tools reach; give --bus-socket too".into());
    }
    if !bus_accounts.is_empty() && bus_socket.is_none() {
        return Err("--bus-account names whose proxy the bus proxy's answer socket hears; give --bus-socket too".into());
    }
    let exposed = exposed.unwrap_or_default();
    if listing_interval.is_some() && !exposed.on() {
        return Err("--listing-interval-s says how often the listing marks listeners for exposed sessions; give --exposed-sessions told or refused too".into());
    }
    let content: policy::footholds::Setting = content.unwrap_or_default();
    match (content.on(), handlers.is_empty()) {
        (false, false) => return Err("--handler names a content handler's image; give --content-sessions told or refused too".into()),
        (true, true) => return Err("--content-sessions told or refused needs a handler: give --handler NAME=own:PATH for each of its own images".into()),
        _ => {}
    }
    let mut names: Vec<&str> = Vec::new();
    for h in &handlers {
        if !names.contains(&h.name.as_str()) {
            names.push(&h.name);
        }
    }
    if let Some(name) = names.iter().find(|n| !handlers.iter().any(|h| h.own() && h.name == **n)) {
        return Err(format!("--handler {name} names no image of its own, NAME=own:PATH"));
    }
    // A mediator's lines are its own images alone: it lists no child, since
    // nothing it runs is held out of every session, and a handler's own
    // image is no mediator's.
    if let Some(name) = names.iter().find(|n| {
        let roles: Vec<crate::content::Role> = handlers.iter().filter(|h| h.name == **n).map(|h| h.role).collect();
        roles.contains(&crate::content::Role::Mediator) && roles.iter().any(|r| *r != crate::content::Role::Mediator)
    }) {
        return Err(format!("--handler {name} is a mediator, NAME=mediator:PATH, whose lines name its own images alone, never an own image or a child"));
    }
    // Nor is a mediator's path named by any other line, under any name, so
    // that what it runs is never held out of a session by the order of the
    // lines.
    if let Some(m) = handlers.iter().find(|m| m.role == crate::content::Role::Mediator && handlers.iter().filter(|h| h.path == m.path).count() > 1) {
        return Err(format!("--handler {} is a mediator's image, which no other --handler line may name", m.line()));
    }
    if names.len() > crate::content::MAX_HANDLERS {
        return Err(format!("--handler names {} handlers, more than {}", names.len(), crate::content::MAX_HANDLERS));
    }
    let network = Network {
        switches: policy::net::Switches {
            network: network.unwrap_or(policy::net::Switch::Off),
            agents_refused: net_agents.unwrap_or(false),
            remote: net_remote.unwrap_or(policy::net::Switch::Told),
        },
        hosts: net_hosts,
        dns_account: dns_account.unwrap_or_else(|| DEFAULT_DNS_ACCOUNT.to_owned()),
        dns_port: dns_port.unwrap_or(DEFAULT_DNS_PORT),
        dns_socket: dns_socket.unwrap_or_else(|| DEFAULT_DNS_SOCKET.to_owned()),
        test_admit,
        test_grace,
    };
    if !network.on() && (net_agents.is_some() || net_remote.is_some() || !network.hosts.is_empty() || network != (Network { switches: network.switches, ..Network::default() })) {
        return Err("the --network- flags say how the network layer judges; give --network told or on too".into());
    }
    if network.on() && outside == Some(false) {
        return Err("--network judges in Guard's BPF programs, which --outside off does not load".into());
    }
    if outside == Some(false) && root_sockets.is_some_and(|s| s != RootSockets::Told) {
        return Err("--root-sockets scripts and all set Guard's BPF programs, which --outside off does not load".into());
    }
    if outside == Some(false) && (signals.is_some_and(|s| s.on()) || attach.is_some_and(|s| s.on())) {
        return Err("--signals and --attach set Guard's BPF programs, which --outside off does not load".into());
    }
    if outside == Some(false) && input.is_some_and(|s| s.on()) {
        return Err("--input judges in Guard's BPF programs, which --outside off does not load".into());
    }
    let volumes = crate::volumes::Config { setting: volumes.unwrap_or(crate::volumes::Setting::Told), listed: volume_list, own: volume_own };
    if let Some(v) = volumes.listed.iter().find(|v| volumes.own.contains(v)) {
        return Err(format!("--volume and --volume-own both name {v:?}, which cannot be removable and the developer's own"));
    }
    if volumes.listed.len().max(volumes.own.len()) > crate::volumes::LIST_MAX {
        return Err(format!("--volume and --volume-own each name at most {} mount points", crate::volumes::LIST_MAX));
    }
    if !volumes.setting.on() && !(volumes.listed.is_empty() && volumes.own.is_empty()) {
        return Err("--volume and --volume-own say which volumes are judged; give --volumes told too".into());
    }
    if outside == Some(false) && (guard_files.is_some_and(|s| s.on()) || guard_signals.is_some_and(|s| s.on())) {
        return Err("--guard-files and --guard-signals set Guard's BPF programs, which --outside off does not load".into());
    }
    if outside == Some(false) && trace_programs.is_some_and(|s| s.on()) {
        return Err("--trace-programs sets Guard's BPF programs, which --outside off does not load".into());
    }
    if !test_trace_places.is_empty() && !trace_programs.is_some_and(|s| s.on()) {
        return Err("--test-trace-place needs --trace-programs told or refused".into());
    }
    if outside == Some(false) && (exec_by_fd.is_some_and(|s| s.on()) || hidden_attributes.is_some_and(|s| s.on())) {
        return Err("--exec-by-fd and --hidden-attributes set BPF programs of Guard's, which --outside off does not load".into());
    }
    if outside == Some(false) && module_loads.is_some_and(|s| s.on()) {
        return Err("--module-loads sets a BPF program of Guard's, which --outside off does not load".into());
    }
    if !test_system_places.is_empty() && system_secrets == Some(policy::footholds::Setting::Off) {
        return Err("--test-system-place names a decoy R-101 judges, which --system-secrets off does not".into());
    }
    if outside == Some(false) && (device_capture.is_some_and(|s| s.on()) || device_raw.is_some_and(|s| s.on())) {
        return Err("--device-capture and --device-raw set Guard's BPF program for devices, which --outside off does not load".into());
    }
    if !test_guard_places.is_empty() && !guard_files.is_some_and(|s| s.on()) && !guard_signals.is_some_and(|s| s.on()) {
        return Err("--test-guard-place needs --guard-files or --guard-signals told or refused".into());
    }
    let trip_setting: policy::tripwire::Setting = trip_setting.unwrap_or_default();
    if !trip_setting.on() && (trip_threshold.is_some() || trip_window.is_some() || trip_day.is_some()) {
        return Err("--tripwire-threshold, --tripwire-window-s and --tripwire-day-threshold set the tripwire's count; with --tripwire off nothing is counted".into());
    }
    let tripwire = policy::tripwire::Limits::new(
        trip_setting,
        trip_threshold.unwrap_or(policy::tripwire::THRESHOLD),
        trip_window.unwrap_or(policy::tripwire::WINDOW),
    )
    .and_then(|l| match trip_day {
        Some(n) => l.with_day(n),
        None => Ok(l),
    })
    .map_err(|e| format!("--tripwire: {e}"))?;
    let log_level = log_level.unwrap_or_default();
    let analyser = control::hold::Setting::new(analyser_action.unwrap_or_default(), analyser_hold, analyser_per_day.unwrap_or(control::hold::PER_DAY)).map_err(|e| format!("--analyser-action: {e}"))?;
    if log_level != LogLevel::Decisions && decision_log.is_none() {
        return Err(format!("--log-level {} needs --decision-log: more records than the decisions would otherwise reach the journal, which accounts beyond root read", log_level.name()));
    }
    Ok(Command::Run(Box::new(Config {
        mode,
        marks: marks.unwrap_or(Marks::Filesystem),
        roots,
        consumers,
        consumers_file,
        git_helper,
        canaries_register,
        no_session_cores,
        stand_in,
        stand_in_for_stall,
        homes,
        closed,
        deadline: deadline.unwrap_or(DEFAULT_DEADLINE),
        stats_every,
        run,
        test_hold,
        control: control.unwrap_or_else(|| Some(crate::wire::DEFAULT_SOCKET.to_owned())),
        account_socket,
        account_allow,
        polkit_socket: polkit_socket_at,
        report_socket,
        decision_log,
        log_level,
        analyser,
        agent_socket,
        agent_proxies,
        agent_clients,
        agent_clients_file,
        agent_client_setgid,
        test_agent_hold,
        bus_socket,
        bus_accounts,
        secret_items_file,
        held_file: held_file.unwrap_or_else(|| DEFAULT_HELD_FILE.to_owned()),
        outside: outside.unwrap_or(true),
        open_flags: open_flags.or(outside).unwrap_or(true),
        // The bus proxy is sessions' way to their bus, so naming it refuses
        // the real bus to them.
        session_bus: match (session_bus, &bus_proxy) {
            (Some(crate::outside::record::Verdict::Told), Some(_)) => return Err("--session-bus told cannot be given with --bus-proxy, which is sessions' way to their bus".into()),
            (_, Some(_)) => crate::outside::record::Verdict::Refused,
            (v, None) => v.unwrap_or(crate::outside::record::Verdict::Told),
        },
        root_sockets: root_sockets.unwrap_or_default(),
        bus_proxy,
        // Both off unless asked for.
        signals: signals.unwrap_or_default(),
        attach: attach.unwrap_or_default(),
        input: input.unwrap_or(policy::footholds::Setting::Told),
        volumes,
        guard_files: guard_files.unwrap_or_default(),
        guard_signals: guard_signals.unwrap_or_default(),
        exec_by_fd: exec_by_fd.unwrap_or_default(),
        hidden_attributes: hidden_attributes.unwrap_or_default(),
        module_loads: module_loads.unwrap_or_default(),
        trace_programs: trace_programs.unwrap_or_default(),
        test_trace_places,
        session_tools: session_tools.unwrap_or(policy::footholds::Setting::Told),
        device_capture: device_capture.unwrap_or(policy::footholds::Setting::Told),
        device_raw: device_raw.unwrap_or(policy::footholds::Setting::Refused),
        test_guard_places,
        path_lookalike: path_lookalike.unwrap_or(policy::footholds::Setting::Refused),
        traces: traces.unwrap_or(policy::footholds::Setting::Refused),
        history: history.unwrap_or_default(),
        test_refuse_sockets,
        test_tracing,
        test_connector_buffer,
        test_pending_max,
        remote: remote.unwrap_or_default(),
        content,
        handlers,
        exposed,
        listing_interval: listing_interval.unwrap_or(DEFAULT_LISTING_INTERVAL),
        network,
        tripwire,
        disguise: disguise.unwrap_or_default(),
        system_secrets: system_secrets.unwrap_or(policy::footholds::Setting::Refused),
        test_system_places,
    })))
}

/// Where the report socket listens when the installer offers it
/// (`packaging/linux/guard-setup.sh`): the path `guard` asks on Linux
/// (`control::paths::SOCKET`), which a test holds them to.
#[cfg(test)]
pub const REPORT_SOCKET: &str = "/run/guard/guardd.sock";

/// A root rule as the configuration names it, `KIND:FORM:VALUE`, for
/// `guard status`, as `guardd` gives its roots on macOS.
pub fn root_spec(r: &RootRule) -> String {
    // The kind as the decision log names it, which `parse_root` takes.
    let kind = match serde_json::to_value(r.kind) {
        Ok(serde_json::Value::String(s)) => s,
        _ => format!("{:?}", r.kind),
    };
    match &r.matcher {
        Matcher::Path(p) => format!("{kind}:path:{p}"),
        Matcher::FileName(n) => format!("{kind}:file:{n}"),
        Matcher::Script(s) => format!("{kind}:script:{s}"),
        Matcher::NpmInstallScript => format!("{kind}:npm"),
        Matcher::CargoBuildScript => format!("{kind}:cargo"),
        Matcher::PythonBuild => format!("{kind}:python"),
        Matcher::RubyBuild => format!("{kind}:ruby"),
        // Signatures name nothing on Linux, and `parse_root` takes none.
        Matcher::SigningId(id) => format!("{kind}:signing:{id}"),
        Matcher::Signed { team_id, signing_id } => format!("{kind}:team:{team_id}:{signing_id}"),
        // Apple's own programs, as guardd gives them (footholds' handlers).
        Matcher::Platform(id) => format!("{kind}:platform:{id}"),
        // A content handler's packaged images; no root rule uses it.
        Matcher::Packaged { path, .. } => format!("{kind}:packaged:{path}"),
    }
}

/// An account `--agent-proxy` names, as `--account-allow` takes one: a
/// name or a number, never root's.
fn parse_agent_account(a: &str, flag: &str) -> Result<String, String> {
    parse_account(a).map_err(|e| e.replace("--account-allow", flag).replace(", which asks at the control socket", ""))
}

/// `ssh`'s identity for the SSH agent alone (`--agent-client`): by its
/// file, as a consumer is, and named ssh.
pub fn parse_agent_client(s: &str) -> Result<Consumer, String> {
    let c = parse_consumer(s).map_err(|e| e.replace("--consumer", "--agent-client"))?;
    if c.credential != policy::Credential::SshKey {
        return Err(format!("--agent-client {s:?}: only ssh uses the SSH agent from a session, so NAME is ssh"));
    }
    Ok(c)
}

/// An account `--account-allow` names: a name or a number, as the password
/// database keeps them, never root's.
fn parse_account(a: &str) -> Result<String, String> {
    let fits = !a.is_empty() && a.len() <= 64 && a.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) && !a.starts_with('-');
    if !fits {
        return Err(format!("--account-allow needs an account's name or number, not {a:?}"));
    }
    if a == "root" || a.bytes().all(|b| b == b'0') {
        return Err("--account-allow never names root, which asks at the control socket".into());
    }
    Ok(a.to_owned())
}

/// A root rule in the forms Linux can use: by path (with `*` for any one
/// name), by file name, by an interpreter's script, or one of the script
/// rules. There is no signing form, since Linux programs carry no
/// signature to match. A forged root only puts a program under the
/// boundary.
pub fn parse_root(s: &str) -> Result<RootRule, String> {
    let fixed = |kind, matcher| Ok(RootRule { kind, matcher });
    match s {
        "install_script:npm" => return fixed(AgentKind::InstallScript, Matcher::NpmInstallScript),
        "build_script:cargo" => return fixed(AgentKind::BuildScript, Matcher::CargoBuildScript),
        "build_script:python" => return fixed(AgentKind::BuildScript, Matcher::PythonBuild),
        "build_script:ruby" => return fixed(AgentKind::BuildScript, Matcher::RubyBuild),
        _ => {}
    }
    let mut parts = s.splitn(3, ':');
    let (Some(kind), Some(how), Some(value)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(format!("--root {s:?} is not KIND:path|file|script:VALUE"));
    };
    let kind = match kind {
        "claude_code" => AgentKind::ClaudeCode,
        "codex" => AgentKind::Codex,
        "gemini_cli" => AgentKind::GeminiCli,
        "copilot_cli" => AgentKind::CopilotCli,
        "opencode" => AgentKind::OpenCode,
        "cursor_agent" => AgentKind::CursorAgent,
        "aider" => AgentKind::Aider,
        "kiro_cli" => AgentKind::KiroCli,
        "cline" => AgentKind::Cline,
        "openclaw" => AgentKind::OpenClaw,
        "install_script" => AgentKind::InstallScript,
        other => return Err(format!("--root kind {other:?} is not a coding agent or install_script")),
    };
    if value.is_empty() {
        return Err(format!("--root {s:?} has an empty value"));
    }
    let matcher = match how {
        "path" if value.starts_with('/') => Matcher::Path(value.into()),
        "path" => return Err(format!("--root {s:?}: a path must be absolute")),
        "file" if value.contains('/') => return Err(format!("--root {s:?}: a file name has no '/'")),
        "file" => Matcher::FileName(value.into()),
        "script" if !kind.is_agent() => return Err(format!("--root {s:?}: only a coding agent is matched by its script")),
        "script" if !value.starts_with('/') || value.split('/').filter(|c| !c.is_empty()).count() < 2 => {
            return Err(format!("--root {s:?}: a script pattern is /FOLDER/FILE or longer"));
        }
        "script" => Matcher::Script(value.into()),
        _ => return Err(format!("--root {s:?}: match by path, file or script on Linux, not {how:?}")),
    };
    Ok(RootRule { kind, matcher })
}

/// A credential's own tool in the one form Linux can use, by its file
/// (`policy::Identity::File`): the signature forms name nothing here.
pub fn parse_consumer(s: &str) -> Result<Consumer, String> {
    let c = Consumer::parse(s)?;
    match c.identity {
        Identity::File { .. } => Ok(c),
        _ => Err(format!("--consumer {s:?}: on Linux a consumer is bound by its file, NAME:file:/PATH:sha256:HEX")),
    }
}

/// A path `--closed` names: absolute, with no empty, `.` or `..` part, a
/// trailing `/` left off, and not `/` itself, which would close every file
/// to every session.
pub fn parse_closed(s: &str) -> Result<String, String> {
    let p = s.strip_suffix('/').unwrap_or(s);
    let plain = p.strip_prefix('/').is_some_and(|rest| rest.split('/').all(|c| !c.is_empty() && c != "." && c != ".."));
    if !plain {
        return Err(format!("--closed {s:?}: give an absolute path with no empty, `.` or `..` part, other than /"));
    }
    Ok(p.to_owned())
}

/// The closed paths, each followed by its real path when `real` resolves it
/// to another plain one. fanotify names an opened file by its real path,
/// every link resolved, so a closed folder given through a link must be
/// matched at the place it leads to. A path that does not resolve, such as
/// one not yet made, is kept as given.
pub fn with_real_paths(closed: &[String], real: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for c in closed {
        for p in std::iter::once(c.clone()).chain(real(c).and_then(|r| parse_closed(&r).ok())) {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// A warning for each closed path not there when guardd-linux starts, as
/// `exists` tells. With `--marks filesystem` one made later is closed if its
/// file system is marked; with `--marks inodes` nothing in it is seen until
/// guardd-linux starts again, since only what is there is marked.
pub fn missing_closed(closed: &[String], marks: Marks, exists: impl Fn(&str) -> bool) -> Vec<String> {
    closed
        .iter()
        .filter(|p| !exists(p))
        .map(|p| match marks {
            Marks::Filesystem => format!("the closed path {p} is not there; made later, it is closed only if its file system is marked"),
            Marks::Inodes => format!("the closed path {p} is not there, so nothing in it is seen until guardd-linux starts again"),
        })
        .collect()
}

/// `PREFIX:MICROS`, an absolute prefix and a hold of at most 10 s.
fn parse_hold(s: &str) -> Result<(String, Duration), String> {
    let bad = || format!("--test-hold {s:?} is not /PREFIX:MICROSECONDS (at most 10000000)");
    let (prefix, micros) = s.rsplit_once(':').ok_or_else(bad)?;
    let micros: u64 = micros.parse().map_err(|_| bad())?;
    if !prefix.starts_with('/') || micros == 0 || micros > 10_000_000 {
        return Err(bad());
    }
    Ok((prefix.to_owned(), Duration::from_micros(micros)))
}

fn value(it: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<String, String> {
    let v = it
        .next()
        .ok_or_else(|| format!("{flag} needs a value"))?
        .into_string()
        .map_err(|a| format!("{flag} value {a:?} is not UTF-8"))?;
    if v.starts_with("--") {
        return Err(format!("{flag} needs a value, not {v:?}"));
    }
    Ok(v)
}

fn set_once<T>(slot: &mut Option<T>, flag: &str, v: T) -> Result<(), String> {
    if slot.replace(v).is_some() {
        return Err(format!("{flag} given twice"));
    }
    Ok(())
}

/// The home folders in `/etc/passwd`'s text that the rules know: under
/// `/home`, and `/root`.
pub fn homes_in_passwd(text: &str) -> Vec<String> {
    let mut homes: Vec<String> = text
        .lines()
        .filter_map(|l| l.split(':').nth(5))
        .filter(|h| *h == "/root" || h.strip_prefix("/home/").is_some_and(|n| !n.is_empty() && !n.contains('/')))
        .map(str::to_owned)
        .collect();
    homes.sort();
    homes.dedup();
    homes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Command, String> {
        parse_args(args.iter().map(OsString::from))
    }

    /// The polkit socket is offered only when asked for, and
    /// asked by a command of its own, which takes nothing else.
    #[test]
    fn the_polkit_socket_is_offered_when_asked_for_and_asked_by_its_own_command() {
        assert_eq!(config(&["--enforce", "--default-roots"]).polkit_socket, None);
        let c = config(&["--enforce", "--default-roots", "--polkit-socket", crate::polkit::DEFAULT_SOCKET]);
        assert_eq!(c.polkit_socket.as_deref(), Some(crate::polkit::DEFAULT_SOCKET));
        assert!(parse(&["--enforce", "--default-roots", "--polkit-socket", "rel.sock"]).is_err());
        assert_eq!(parse(&["--polkit-ask", "4242"]), Ok(Command::PolkitAsk { pid: 4242, socket: crate::polkit::DEFAULT_SOCKET.into() }));
        assert_eq!(
            parse(&["--polkit-ask", "4242", "--polkit-socket", "/run/x/p.sock"]),
            Ok(Command::PolkitAsk { pid: 4242, socket: "/run/x/p.sock".into() })
        );
        for bad in [&["--polkit-ask"][..], &["--polkit-ask", "x"], &["--polkit-ask", "1", "--enforce"], &["--polkit-ask", "1", "--polkit-socket"], &["--polkit-ask", "1", "--polkit-socket", "p.sock"]] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    /// R-035's setting: told unless given, each of off, told and refused
    /// taken, a repeat and a word that is none of them refused, and not
    /// given with the programs it is judged by turned off.
    #[test]
    fn the_input_setting_is_told_unless_given_and_checked() {
        use policy::footholds::Setting;
        let base = ["--enforce", "--default-roots"];
        assert_eq!(config(&base).input, Setting::Told, "told by default");
        for (word, want) in [("off", Setting::Off), ("told", Setting::Told), ("refused", Setting::Refused)] {
            let mut args = base.to_vec();
            args.extend(["--input", word]);
            assert_eq!(config(&args).input, want, "{word}");
        }
        for bad in [&["--input", "on"][..], &["--input", "Refused"], &["--input"], &["--input", "told", "--input", "refused"], &["--outside", "off", "--input", "refused"], &["--outside", "off", "--input", "told"]] {
            let mut args = base.to_vec();
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        let mut args = base.to_vec();
        args.extend(["--outside", "off", "--input", "off"]);
        assert_eq!(config(&args).input, Setting::Off, "off with the programs off is no contradiction");
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("[--input off|told|refused]") && usage.contains("--input sets how a session's connection to a display, audio or accessibility server is judged (R-035)"), "{usage}");
    }

    /// R-100's history setting: told unless given; off and told taken, refused
    /// refused with its reason; given once; and named in the usage.
    #[test]
    fn the_history_setting_is_told_unless_given_and_never_refused() {
        use policy::records::History;
        let base = ["--enforce", "--default-roots"];
        assert_eq!(config(&base).history, History::Told, "told by default");
        for (word, want) in [("off", History::Off), ("told", History::Told)] {
            let mut args = base.to_vec();
            args.extend(["--history", word]);
            assert_eq!(config(&args).history, want, "{word}");
        }
        let Err(refused) = parse(&[&base[..], &["--history", "refused"]].concat()) else { panic!("refused was taken") };
        assert!(refused.contains("--history is off or told, not refused") && refused.contains("rewrite their history"), "{refused}");
        for bad in [&["--history", "on"][..], &["--history", "Told"], &["--history"], &["--history", "told", "--history", "off"], &["--history", ""]] {
            let mut args = base.to_vec();
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        // With the BPF programs off the setting still stands: it is judged by
        // the daemon's own open decision.
        let mut args = base.to_vec();
        args.extend(["--outside", "off", "--history", "told"]);
        assert_eq!(config(&args).history, History::Told);
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("[--history off|told]") && usage.contains("--history sets whether a session's write to the history a shell or a command keeps (R-100) is told"), "{usage}");
    }

    /// R-103's setting: told unless given; off and told taken; refused is
    /// no setting, since a name is not an identity; given once; not tied to
    /// the BPF programs, which it does not use.
    #[test]
    fn the_session_tools_setting_is_told_unless_given_and_never_refused() {
        use policy::footholds::Setting;
        let base = ["--enforce", "--default-roots"];
        assert_eq!(config(&base).session_tools, Setting::Told, "told by default");
        for (word, want) in [("off", Setting::Off), ("told", Setting::Told)] {
            let mut args = base.to_vec();
            args.extend(["--session-tools", word]);
            assert_eq!(config(&args).session_tools, want, "{word}");
        }
        for bad in [&["--session-tools", "refused"][..], &["--session-tools", "on"], &["--session-tools", "Told"], &["--session-tools"], &["--session-tools", "told", "--session-tools", "off"]] {
            let mut args = base.to_vec();
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        let mut args = base.to_vec();
        args.extend(["--outside", "off", "--session-tools", "told"]);
        assert_eq!(config(&args).session_tools, Setting::Told, "R-103 runs in the exec worker, so --outside off does not touch it");
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("[--session-tools off|told]") && usage.contains("--session-tools sets whether a session's run of a program a table names is told (R-103)"), "{usage}");
    }

    /// R-102's settings: capture told and raw refused unless given, each of
    /// the three words taken for each, apart from the other, given once, and
    /// neither given on with --outside off, which loads no program.
    #[test]
    fn the_device_settings_are_capture_told_and_raw_refused_unless_given() {
        use policy::footholds::Setting::{self, Off, Refused, Told};
        let base = ["--enforce", "--default-roots"];
        let c = config(&base);
        assert_eq!((c.device_capture, c.device_raw), (Told, Refused), "the defaults");
        for (word, want) in [("off", Off), ("told", Told), ("refused", Refused)] {
            let mut args = base.to_vec();
            args.extend(["--device-capture", word]);
            let c = config(&args);
            assert_eq!((c.device_capture, c.device_raw), (want, Refused), "{word}: capture alone");
            let mut args = base.to_vec();
            args.extend(["--device-raw", word]);
            let c = config(&args);
            assert_eq!((c.device_capture, c.device_raw), (Told, want), "{word}: raw alone");
        }
        for bad in [
            &["--device-capture", "on"][..],
            &["--device-capture", "Told"],
            &["--device-capture"],
            &["--device-raw", "yes"],
            &["--device-raw"],
            &["--device-capture", "told", "--device-capture", "off"],
            &["--device-raw", "off", "--device-raw", "off"],
            &["--outside", "off", "--device-capture", "told"],
            &["--outside", "off", "--device-raw", "refused"],
        ] {
            let mut args = base.to_vec();
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        let mut args = base.to_vec();
        args.extend(["--outside", "off", "--device-capture", "off", "--device-raw", "off"]);
        let c = config(&args);
        assert_eq!((c.outside, c.device_capture, c.device_raw), (false, Setting::Off, Setting::Off), "off with the program off is no conflict");
        let mut args = base.to_vec();
        args.extend(["--outside", "off"]);
        assert!(parse(&args).is_ok(), "the defaults alone, with the programs off, are no conflict: nothing is asked for");
        let usage = USAGE.replace("\n  ", " ");
        assert!(
            usage.contains("[--device-capture off|told|refused] [--device-raw off|told|refused]") && usage.contains("--device-capture and --device-raw set Guard's BPF program for a session's open of a device node (R-102)"),
            "{usage}"
        );
    }

    /// R-036's settings: told unless given; off and told taken, refused
    /// refused with its reason, since a notification comes after the change;
    /// each list a plain absolute mount point, none twice, none in both
    /// lists, at most the limit, and lists with the setting off refused.
    #[test]
    fn the_volume_settings_are_told_unless_given_and_checked() {
        use crate::volumes::{Config as Volumes, Setting};
        let base = ["--enforce", "--default-roots"];
        assert_eq!(config(&base).volumes, Volumes::default());
        assert_eq!(config(&base).volumes.setting, Setting::Told, "told by default");
        fn with<'a>(extra: &[&'a str]) -> Vec<&'a str> {
            let mut a = vec!["--enforce", "--default-roots"];
            a.extend_from_slice(extra);
            a
        }
        let c = config(&with(&["--volume", "/mnt/usb", "--volume", "/mnt/b", "--volume-own", "/mnt/scratch"]));
        assert_eq!((c.volumes.listed, c.volumes.own), (vec!["/mnt/usb".to_owned(), "/mnt/b".to_owned()], vec!["/mnt/scratch".to_owned()]));
        assert_eq!(config(&with(&["--volumes", "off"])).volumes.setting, Setting::Off);
        assert_eq!(config(&with(&["--volumes", "told"])).volumes.setting, Setting::Told);
        let Err(refused) = parse(&with(&["--volumes", "refused"])) else { panic!("refused was taken") };
        assert!(refused.contains("not refused") && refused.contains("after it is made") && refused.contains("cannot refuse"), "{refused}");
        let many: Vec<String> = (0..=crate::volumes::LIST_MAX).map(|i| format!("/mnt/v{i}")).collect();
        let mut over = base.to_vec();
        for m in &many {
            over.extend(["--volume", m]);
        }
        assert!(parse(&over).is_err(), "one past the limit");
        over.truncate(over.len() - 2);
        assert!(parse(&over).is_ok(), "at the limit");
        for bad in [
            &["--volumes", "on"][..],
            &["--volumes"],
            &["--volumes", "told", "--volumes", "off"],
            &["--volume", "mnt/usb"],
            &["--volume", "/"],
            &["--volume", "/mnt/usb/"],
            &["--volume", "/mnt/../usb"],
            &["--volume", "/mnt//usb"],
            &["--volume"],
            &["--volume", "/mnt/usb", "--volume", "/mnt/usb"],
            &["--volume-own", "/a", "--volume-own", "/a"],
            &["--volume", "/mnt/usb", "--volume-own", "/mnt/usb"],
            &["--volumes", "off", "--volume", "/mnt/usb"],
            &["--volumes", "off", "--volume-own", "/mnt/usb"],
        ] {
            assert!(parse(&with(bad)).is_err(), "{bad:?}");
        }
        // A mount point is a path, which may be longer than the name a socket
        // is bound to; the limit is the kernel's for a path.
        let longer_than_a_socket = format!("/{}", "a".repeat(120));
        assert!(parse(&with(&["--volume", &longer_than_a_socket, "--volume-own", &format!("/{}", "b".repeat(300))])).is_ok(), "a mount point is no socket's name");
        let longest = format!("/{}", "a".repeat(crate::volumes::MOUNT_MAX - 1));
        assert!(parse(&with(&["--volume", &longest])).is_ok(), "the kernel's longest path");
        let too_long = format!("/{}", "a".repeat(crate::volumes::MOUNT_MAX));
        let Err(msg) = parse(&with(&["--volume", &too_long])) else { panic!("a path past the kernel's limit was taken") };
        assert!(msg.contains("at most 4095 bytes"), "{msg}");
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("[--volumes off|told [--volume /abs/MOUNT]... [--volume-own /abs/MOUNT]...]") && usage.contains("--volumes sets how a session's use of a volume"), "{usage}");
    }

    /// The bus proxy's answer socket is off unless given, and its being
    /// given is how the daemon knows the proxy is installed; the Secret
    /// Service's mapping is a plain path, and needs the socket.
    #[test]
    fn the_bus_proxys_answer_socket_and_its_items() {
        let base = ["--enforce", "--default-roots"];
        let c = config(&base);
        assert_eq!((c.bus_socket, c.secret_items_file), (None, None));
        let c = config(&["--enforce", "--default-roots", "--bus-socket", crate::bus_wire::DEFAULT_BUS_SOCKET, "--secret-items-file", "/etc/guard-linux/secret-items"]);
        assert_eq!(c.bus_socket.as_deref(), Some("/run/guard-linux-bus/ask.sock"));
        assert_eq!(c.secret_items_file.as_deref(), Some("/etc/guard-linux/secret-items"));
        for b in [
            &["--bus-socket", "ask.sock"][..],
            &["--bus-socket", "/a", "--bus-socket", "/b"],
            &["--bus-socket", "/run/a/"],
            &["--secret-items-file", "/etc/guard-linux/secret-items"],
            &["--bus-socket", "/a", "--secret-items-file", "/etc/../x"],
        ] {
            let mut args = base.to_vec();
            args.extend_from_slice(b);
            assert!(parse(&args).is_err(), "{b:?}");
        }
        let usage = USAGE.replace("\n  ", " ");
        for words in ["--bus-socket offers the bus proxy's answer socket", "/run/user/UID/guard-bus", "--secret-items-file names", "refused the Secret Service"] {
            assert!(usage.contains(words), "{words}: {usage}");
        }
    }

    /// The answer socket hears only the accounts --bus-account names, by name
    /// or number, never root's, each once, and only with the socket.
    #[test]
    fn the_bus_proxys_accounts() {
        let base = ["--enforce", "--default-roots", "--bus-socket", crate::bus_wire::DEFAULT_BUS_SOCKET];
        assert!(config(&base).bus_accounts.is_empty(), "none unless named");
        let mut args = base.to_vec();
        args.extend_from_slice(&["--bus-account", "dev", "--bus-account", "1001"]);
        assert_eq!(config(&args).bus_accounts, vec!["dev".to_owned(), "1001".to_owned()]);
        for b in [&["--bus-account"][..], &["--bus-account", "root"], &["--bus-account", "0"], &["--bus-account", "a b"], &["--bus-account", "dev", "--bus-account", "dev"]] {
            let mut args = base.to_vec();
            args.extend_from_slice(b);
            assert!(parse(&args).is_err(), "{b:?}");
        }
        assert!(parse(&["--enforce", "--default-roots", "--bus-account", "dev"]).is_err(), "needs --bus-socket");
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("--bus-account names an account whose proxy it hears"), "{usage}");
    }

    /// The SSH agent's answer socket is off unless given; each proxy names
    /// an account of its own and its developer, never root, and needs the
    /// socket; an agent client is ssh by its file, and nothing else.
    #[test]
    fn the_agent_socket_and_its_proxies_and_clients() {
        let base = ["--enforce", "--default-roots"];
        let c = config(&base);
        assert_eq!((c.agent_socket, c.agent_proxies.len(), c.agent_clients.len(), c.agent_clients_file), (None, 0, 0, None));
        let ssh = format!("ssh:file:/usr/bin/ssh:sha256:{}", "ab".repeat(32));
        let c = config(&[
            "--enforce",
            "--default-roots",
            "--agent-socket",
            crate::agent_wire::DEFAULT_AGENT_SOCKET,
            "--agent-proxy",
            "guard-ssh-1000:dev",
            "--agent-proxy",
            "guard-ssh-1000:dev",
            "--agent-proxy",
            "998:1001",
            "--agent-client",
            &ssh,
            "--agent-clients-file",
            "/etc/guard-linux/agent-clients",
        ]);
        assert_eq!(c.agent_socket.as_deref(), Some(crate::agent_wire::DEFAULT_AGENT_SOCKET));
        assert_eq!(c.agent_proxies, vec![("guard-ssh-1000".to_owned(), "dev".to_owned()), ("998".to_owned(), "1001".to_owned())]);
        assert_eq!(c.agent_clients, vec![Consumer::parse(&ssh).unwrap()]);
        assert_eq!(c.agent_clients_file.as_deref(), Some("/etc/guard-linux/agent-clients"));
        assert!(!c.agent_client_setgid, "off unless given");
        assert!(config(&["--enforce", "--default-roots", "--agent-client-setgid"]).agent_client_setgid);
        assert!(USAGE.contains("--agent-client-setgid says the installer has made ssh set-group-ID"));
        let git = format!("git:file:/usr/bin/git:sha256:{}", "ab".repeat(32));
        let bad: [&[&str]; 11] = [
            &["--agent-client-setgid", "--agent-client-setgid"],
            &["--agent-proxy", "guard-ssh-1000:dev"],
            &["--agent-socket", "/run/a", "--agent-proxy", "dev"],
            &["--agent-socket", "/run/a", "--agent-proxy", "root:dev"],
            &["--agent-socket", "/run/a", "--agent-proxy", "guard:0"],
            &["--agent-socket", "/run/a", "--agent-proxy", "dev:dev"],
            &["--agent-socket", "ask.sock"],
            &["--agent-socket", "/a", "--agent-socket", "/b"],
            &["--agent-client", &git],
            &["--agent-client", "ssh:platform:com.apple.ssh"],
            &["--agent-clients-file", "/etc/../agent-clients"],
        ];
        for b in bad {
            let mut args = base.to_vec();
            args.extend_from_slice(b);
            assert!(parse(&args).is_err(), "{b:?}");
        }
        let e = parse(&["--enforce", "--default-roots", "--agent-client", &git]).unwrap_err();
        assert!(e.contains("only ssh"), "{e}");
        assert_eq!(config(&base).test_agent_hold, None);
        assert_eq!(config(&["--enforce", "--default-roots", "--test-agent-hold", "500"]).test_agent_hold, Some(Duration::from_millis(500)));
        for bad in ["0", "3001", "x"] {
            assert!(parse(&["--enforce", "--default-roots", "--test-agent-hold", bad]).is_err(), "{bad}");
        }
    }

    fn config(args: &[&str]) -> Config {
        match parse(args) {
            Ok(Command::Run(c)) => *c,
            other => panic!("expected a config, got {other:?}"),
        }
    }

    /// Each setting `guard get` shows that is a flag here takes the words its
    /// table gives and no other setting's, is reported by the same word, and is
    /// at its usual one unless the unit gives it.
    #[test]
    fn the_flags_take_the_words_of_guards_table_of_settings() {
        const NAMES: [&str; 6] = ["connections", "docker", "drives", "records", "searching", "log-detail"];
        let rows: Vec<Vec<&str>> = include_str!("../../guard/src/settings.tsv").lines().filter(|l| l.starts_with("linux\t")).map(|l| l.split('\t').collect()).collect();
        let is = |c: &Config, name: &str| {
            let mut said = ::control::protocol::LinuxOutside::default();
            crate::report::network_status(&mut said, c.network.switches.network);
            crate::report::root_sockets_status(&mut said, c.root_sockets);
            match name {
                "connections" => said.network,
                "docker" => said.root_sockets,
                "drives" => c.volumes.setting.name().to_owned(),
                "records" => serde_json::to_value(crate::report::traces_word(c.traces)).unwrap().as_str().unwrap().to_owned(),
                "searching" => c.tripwire.setting.name().to_owned(),
                _ => c.log_level.name().to_owned(),
            }
        };
        let words: std::collections::BTreeSet<&str> = rows.iter().map(|r| r[5]).collect();
        for name in NAMES {
            let of: Vec<&Vec<&str>> = rows.iter().filter(|r| r[1] == name).collect();
            let flag = of[0][6].split(' ').next().expect("a flag");
            for word in &words {
                let mut args = vec!["--enforce", "--default-roots", "--decision-log", "/var/lib/guard-linux/decisions.jsonl", flag, word];
                if name == "connections" && *word != "off" {
                    args.extend(["--network-dns-socket", "/run/guard-dns/dns.sock"]);
                }
                let taken = match parse(&args) {
                    Ok(Command::Run(c)) => Some(is(&c, name)),
                    _ => None,
                };
                assert_eq!(taken.as_deref(), of.iter().any(|r| r[5] == *word).then_some(*word), "{args:?}");
            }
            let usual = of.iter().find(|r| r[3] == "usual").expect("a usual value")[5];
            // The unit always gives these two.
            if !["connections", "log-detail"].contains(&name) {
                assert_eq!(is(&config(&["--enforce", "--default-roots"]), name), usual, "{name}");
            }
        }
    }

    /// R-045's setting is told unless given, off or told once; any other word
    /// is refused, and the help says it.
    #[test]
    fn the_disguise_setting_is_told_unless_given() {
        use policy::disguise::Setting;
        assert_eq!(config(&["--enforce", "--default-roots"]).disguise, Setting::Told);
        for (word, s) in [("off", Setting::Off), ("told", Setting::Told)] {
            assert_eq!(config(&["--enforce", "--default-roots", "--disguise", word]).disguise, s, "{word}");
        }
        for bad in [&["--disguise", "refused"][..], &["--disguise", "on"], &["--disguise"], &["--disguise", ""], &["--disguise", "told", "--disguise", "off"]] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        let usage = USAGE.replace("\n  ", " ");
        assert!(USAGE.contains("[--disguise off|told]") && usage.contains("--disguise sets R-045") && usage.contains("tells and never refuses") && usage.contains("at most 50 times for a session"));
    }

    /// The remote switch: off unless given, as `off`, `told` or `refused`,
    /// once; any other word refused.
    #[test]
    fn the_remote_switch_is_off_unless_given() {
        use policy::footholds::Setting;
        assert_eq!(config(&["--enforce", "--default-roots"]).remote, Setting::Off);
        for (word, s) in [("off", Setting::Off), ("told", Setting::Told), ("refused", Setting::Refused)] {
            assert_eq!(config(&["--enforce", "--default-roots", "--remote-sessions", word]).remote, s, "{word}");
        }
        for bad in [&["--remote-sessions", "on"][..], &["--remote-sessions"], &["--remote-sessions", "told", "--remote-sessions", "told"]] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
    }

    /// The content switch: off unless given; with it on, at least one
    /// handler named by `--handler`, whose lines group by name, each
    /// name's images in the
    /// order given; a handler with no image of its own, a line that is not
    /// one, a handler given with the switch off, or more names than lineage
    /// keeps, refused.
    #[test]
    fn the_content_switch_is_off_unless_given_and_names_its_handlers() {
        use policy::footholds::Setting;
        let c = config(&["--enforce", "--default-roots"]);
        assert_eq!((c.content, c.handlers.len()), (Setting::Off, 0));
        let on = config(&[
            "--enforce",
            "--default-roots",
            "--content-sessions",
            "told",
            "--handler",
            "browser=own:/usr/bin/timeout",
            "--handler",
            "mediator=own:/usr/bin/setsid",
            "--handler",
            "browser=child:/usr/bin/nice",
        ]);
        assert_eq!(on.content, Setting::Told);
        assert_eq!(on.handlers.iter().map(crate::content::Image::line).collect::<Vec<_>>(), ["browser=own:/usr/bin/timeout", "mediator=own:/usr/bin/setsid", "browser=child:/usr/bin/nice"]);
        assert_eq!((on.remote, on.exposed), (Setting::Off, Setting::Off), "each switch apart");
        let refused = config(&["--enforce", "--default-roots", "--content-sessions", "refused", "--handler", "v=own:/usr/bin/md5sum"]);
        assert_eq!(refused.content, Setting::Refused);
        let mediator = config(&["--enforce", "--default-roots", "--content-sessions", "told", "--handler", "m=mediator:/usr/libexec/flatpak-session-helper"]);
        assert_eq!(mediator.handlers[0].role, crate::content::Role::Mediator, "a mediator alone is a handler");
        let many: Vec<String> = (0..64).flat_map(|i| ["--handler".to_owned(), format!("h{i}=own:/usr/bin/timeout")]).collect();
        let mut too_many = vec!["--enforce", "--default-roots", "--content-sessions", "told"];
        too_many.extend(many.iter().map(String::as_str));
        assert!(parse(&too_many).is_err(), "more handlers than lineage keeps");
        for bad in [
            &["--content-sessions", "on", "--handler", "b=own:/usr/bin/timeout"][..],
            &["--content-sessions"],
            &["--content-sessions", "told"],
            &["--content-sessions", "told", "--content-sessions", "told", "--handler", "b=own:/usr/bin/timeout"],
            &["--content-sessions", "told", "--handler", "b=child:/usr/bin/nice"],
            &["--content-sessions", "told", "--handler", "b=own:/usr/bin/bash"],
            &["--content-sessions", "told", "--handler", "b=own:usr/bin/timeout"],
            &["--content-sessions", "told", "--handler"],
            &["--handler", "b=own:/usr/bin/timeout"],
            &["--content-sessions", "off", "--handler", "b=own:/usr/bin/timeout"],
            // A mediator lists no child and is no handler's own image too.
            &["--content-sessions", "told", "--handler", "m=mediator:/usr/bin/chrt", "--handler", "m=child:/usr/bin/nice"],
            &["--content-sessions", "told", "--handler", "m=mediator:/usr/bin/chrt", "--handler", "m=own:/usr/bin/timeout"],
            // Nor is its path named under another name, in either order.
            &["--content-sessions", "told", "--handler", "b=own:/usr/bin/chrt", "--handler", "m=mediator:/usr/bin/chrt"],
            &["--content-sessions", "told", "--handler", "m=mediator:/usr/bin/chrt", "--handler", "b=own:/usr/bin/timeout", "--handler", "b=child:/usr/bin/chrt"],
            &["--content-sessions", "told", "--handler", "m=mediator:/usr/bin/chrt", "--handler", "n=mediator:/usr/bin/chrt"],
        ] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        assert!(USAGE.contains("--content-sessions off|told|refused") && USAGE.contains("--handler NAME=own:PATH") && USAGE.contains("--check-handler"));
    }

    /// `--check-handler LINE` judges one handler's line and stops, so it
    /// must be the only argument.
    #[test]
    fn check_handler_takes_one_line_alone() {
        assert_eq!(parse(&["--check-handler", "browser=own:/usr/bin/timeout"]), Ok(Command::CheckHandler("browser=own:/usr/bin/timeout".into())));
        assert!(parse(&["--check-handler"]).is_err());
        assert!(parse(&["--check-handler", "a=own:/usr/bin/timeout", "--enforce"]).is_err());
        assert!(parse(&["--enforce", "--default-roots", "--check-handler", "a=own:/usr/bin/timeout"]).is_err());
    }

    /// The network layer's switches: off unless given while it is built;
    /// told or on, with agents told and
    /// a remote login told unless given; hosts added to a list by its name;
    /// the forwarder's account, first port and socket; each flag but the
    /// switch refused with the layer off, and the layer with the BPF
    /// programs off.
    #[test]
    fn the_network_switches_are_off_unless_given_and_checked() {
        use policy::net::{List, Switch};
        let c = config(&["--enforce", "--default-roots"]);
        assert!(!c.network.on());
        assert_eq!(c.network, Network::default());
        let c = config(&["--enforce", "--default-roots", "--network", "on", "--network-host", "npm=Registry.Guard.Test.", "--network-host", "anthropic=registry.guard.test", "--network-dns-port", "990"]);
        assert!(c.network.on());
        assert_eq!((c.network.switches.agents_refused, c.network.switches.remote), (false, Switch::Told));
        assert_eq!(c.network.hosts_of(List::Npm), vec!["registry.npmjs.org".to_owned(), "registry.guard.test".to_owned()]);
        assert!(c.network.hosts_of(List::Anthropic).contains(&"registry.guard.test".to_owned()));
        assert_eq!(c.network.dns_port, 990);
        let c = config(&["--enforce", "--default-roots", "--network", "told", "--network-agents", "refused", "--network-remote", "refused"]);
        assert_eq!((c.network.switches.network, c.network.switches.agents_refused, c.network.switches.remote), (Switch::Told, true, Switch::On));
        for bad in [
            &["--network", "yes"][..],
            &["--network-agents", "refused"],
            &["--network", "off", "--network-host", "npm=x.test"],
            &["--network", "on", "--network-host", "pip=x.test"],
            &["--network", "on", "--network-host", "npm=bad host"],
            &["--network", "on", "--network-dns-port", "53"],
            &["--network", "on", "--network-dns-port", "0"],
            // A port any account may bind.
            &["--network", "on", "--network-dns-port", "1010"],
            &["--network", "on", "--network-dns-port", "5300"],
            &["--network", "on", "--network-dns-socket", "dns.sock"],
            &["--network", "on", "--network-dns-account", "Guard DNS"],
            &["--network", "on", "--outside", "off"],
            &["--network", "on", "--network", "on"],
        ] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse_args(args.iter().map(OsString::from)).is_err(), "{bad:?}");
        }
        assert!(USAGE.contains("--network off|told|on") && USAGE.contains("--network-host LIST=HOST"));
    }

    /// R-044, the records of what happened: refused unless given, then
    /// `off`, `told` or `refused`, once; asked for apart from every other
    /// setting; and the help says so.
    #[test]
    fn the_traces_rule_is_refused_unless_given() {
        use policy::footholds::Setting;
        assert_eq!(config(&["--enforce", "--default-roots"]).traces, Setting::Refused);
        for (word, s) in [("off", Setting::Off), ("told", Setting::Told), ("refused", Setting::Refused)] {
            let c = config(&["--enforce", "--default-roots", "--traces", word]);
            assert_eq!(c.traces, s, "{word}");
            let c = config(&["--enforce", "--default-roots", "--traces", word, "--attach", "told"]);
            assert_eq!((c.traces, c.attach), (s, Setting::Told), "{word}: apart from the attach program");
            let c = config(&["--enforce", "--default-roots", "--traces", word, "--outside", "off"]);
            assert_eq!((c.traces, c.outside), (s, false), "{word}: no BPF program, so no conflict with --outside off");
        }
        for bad in [&["--traces", "on"][..], &["--traces"], &["--traces", "Told"], &["--traces", "told", "--traces", "told"], &["--traces", ""]] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse_args(args.iter().map(OsString::from)).is_err(), "{bad:?}");
        }
        assert!(USAGE.contains("--traces off|told|refused"));
        let help: String = USAGE.split_whitespace().collect::<Vec<_>>().join(" ");
        for said in ["--traces sets R-044, refused unless given", "refused with refused, let through and told with told, and not judged with off", "never undone", "only their removal is told", "with --marks inodes no open of one is seen"] {
            assert!(help.contains(said), "{said}");
        }
    }

    /// R-033's two programs: the dumping signal's and the attach check's are
    /// each off unless given, each `off`, `told` or `refused`, once;
    /// neither on with the BPF programs left out. `told` and `refused` work
    /// when asked for.
    #[test]
    fn the_signal_and_attach_programs_are_off_unless_given() {
        use policy::footholds::Setting;
        let c = config(&["--enforce", "--default-roots"]);
        assert_eq!((c.signals, c.attach), (Setting::Off, Setting::Off));
        for (word, s) in [("off", Setting::Off), ("told", Setting::Told), ("refused", Setting::Refused)] {
            let c = config(&["--enforce", "--default-roots", "--signals", word, "--attach", word]);
            assert_eq!((c.signals, c.attach), (s, s), "{word}");
            let c = config(&["--enforce", "--default-roots", "--attach", word]);
            assert_eq!((c.signals, c.attach), (Setting::Off, s), "{word}: each apart");
            let c = config(&["--enforce", "--default-roots", "--signals", word]);
            assert_eq!((c.signals, c.attach), (s, Setting::Off), "{word}: each apart");
        }
        for bad in [
            &["--signals", "on"][..],
            &["--signals"],
            &["--attach", "yes"],
            &["--attach"],
            &["--signals", "told", "--signals", "refused"],
            &["--attach", "told", "--attach", "told"],
            &["--outside", "off", "--signals", "refused"],
            &["--outside", "off", "--attach", "told"],
        ] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse_args(args.iter().map(OsString::from)).is_err(), "{bad:?}");
        }
        let c = config(&["--enforce", "--default-roots", "--outside", "off", "--signals", "off", "--attach", "off"]);
        assert_eq!((c.outside, c.signals, c.attach), (false, Setting::Off, Setting::Off), "off with the programs off is no conflict");
        assert!(USAGE.contains("--signals off|told|refused") && USAGE.contains("--attach off|told|refused"));
        assert!(USAGE.contains("not judged with off, which is the default") && USAGE.contains("Both are off by default"), "the help says both are off");
        // And what each leaves and costs: told holds for
        // every kind of session, a remote login is a session, the attach
        // routes in full, the two routes to a dump no signal sees, a session
        // refused its own process in three cases, and a downgrade.
        let help: String = USAGE.split_whitespace().collect::<Vec<_>>().join(" ");
        for said in [
            "Both are off by default, and on only when asked for. Told is told for every kind of session, the remote, content and exposed kinds' included",
            "A remote login is a session: where a program refuses, a thread dump (kill -3), jstack, jcmd or gdb -p of a process outside that login is refused to it too",
            "a read of /proc/PID/syscall, /proc/PID/stack or /proc/PID/personality, or perf_event_open with sigtrap",
            "by lowering its CPU or file-size limit, which makes the kernel raise SIGXCPU or SIGXFSZ in it when it passes the limit, or by routing a signal through the owner of a file, F_SETOWN with F_SETSIG, which another kernel hook judges",
            "A session can be refused its own process in three cases",
            format!("one past the {} cgroup hierarchies they read", crate::outside::progs::LINKS).as_str(),
            "An older guardd-linux started over this one's pins does not know these two programs and leaves them in place until a reboot or --outside off",
        ] {
            assert!(help.contains(said), "{said}");
        }
    }

    /// R-101: refused unless given, which refuses the keys and tells the
    /// password files; each word once; no word but the three; the decoys
    /// for a check a plain absolute path each, at most eight, and none
    /// needed for the setting itself.
    #[test]
    fn system_secrets_are_refused_unless_given_and_a_decoy_needs_a_plain_path() {
        use policy::footholds::Setting::{Off, Refused, Told};
        let c = config(&["--enforce", "--default-roots"]);
        assert_eq!((c.system_secrets, c.test_system_places.len()), (Refused, 0), "absent means refused");
        for (word, s) in [("off", Off), ("told", Told), ("refused", Refused)] {
            let c = config(&["--enforce", "--default-roots", "--system-secrets", word]);
            assert_eq!(c.system_secrets, s, "{word}");
        }
        for bad in [
            &["--system-secrets", "on"][..],
            &["--system-secrets"],
            &["--system-secrets", "told", "--system-secrets", "told"],
            &["--test-system-place", "relative"],
            &["--test-system-place", "/tmp/a b/../c"],
            &["--test-system-place", "accounts:relative"],
            &["--test-system-place", "accounts:"],
            &["--test-system-place"],
        ] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse_args(args.iter().map(OsString::from)).is_err(), "{bad:?}");
        }
        let places: Vec<String> = (0..policy::system::MAX_TEST_PLACES).map(|i| format!("/tmp/decoy-{i}")).collect();
        let mut args = vec!["--enforce", "--default-roots"];
        for p in &places {
            args.extend(["--test-system-place", p.as_str()]);
        }
        assert_eq!(config(&args).test_system_places, places);
        args.extend(["--test-system-place", "/tmp/ninth"]);
        assert!(parse_args(args.iter().map(OsString::from)).is_err(), "a ninth");
        let c = config(&["--enforce", "--default-roots", "--test-system-place", "accounts:/tmp/shadow-decoy", "--test-system-place", "/tmp/key-decoy"]);
        assert_eq!(c.test_system_places, ["accounts:/tmp/shadow-decoy", "/tmp/key-decoy"], "a password file's decoy is named so");
        assert!(parse_args(["--enforce", "--default-roots", "--system-secrets", "off", "--test-system-place", "/tmp/decoy"].iter().map(OsString::from)).is_err(), "a decoy of a rule that is off");
        for word in ["told", "refused"] {
            let c = config(&["--enforce", "--default-roots", "--system-secrets", word, "--test-system-place", "/tmp/decoy"]);
            assert_eq!(c.test_system_places, ["/tmp/decoy"], "{word}");
        }
        let help: String = USAGE.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(help.contains("--system-secrets off|told|refused") && help.contains("--test-system-place PATH"));
    }

    /// R-008's two programs for Guard's own files and programs: a session's
    /// removal, renaming and change of mode, owner or size of them, and its
    /// signal to one of them, each off unless given, each setting its own,
    /// each word once, and never with the BPF programs left out; the decoys
    /// for a check need a program on, a plain absolute path each, at most
    /// eight.
    #[test]
    fn the_programs_for_guards_own_files_and_programs_are_off_unless_given_each_by_its_own_setting() {
        use policy::footholds::Setting::{self, Off, Refused, Told};
        let c = config(&["--enforce", "--default-roots"]);
        assert_eq!((c.guard_files, c.guard_signals, c.test_guard_places.len()), (Off, Off, 0), "absent means off");
        for (word, s) in [("off", Off), ("told", Told), ("refused", Refused)] {
            let c = config(&["--enforce", "--default-roots", "--guard-files", word, "--guard-signals", word]);
            assert_eq!((c.guard_files, c.guard_signals), (s, s), "{word}");
            let c = config(&["--enforce", "--default-roots", "--guard-files", word]);
            assert_eq!((c.guard_files, c.guard_signals), (s, Off), "{word}: the files alone");
            let c = config(&["--enforce", "--default-roots", "--guard-signals", word]);
            assert_eq!((c.guard_files, c.guard_signals), (Off, s), "{word}: the signals alone");
        }
        let c = config(&["--enforce", "--default-roots", "--guard-files", "told", "--guard-signals", "refused"]);
        assert_eq!((c.guard_files, c.guard_signals), (Told, Refused), "set apart");
        let c = config(&["--enforce", "--default-roots", "--guard-files", "refused", "--test-guard-place", "/tmp/decoy", "--test-guard-place", "/tmp/decoy-folder"]);
        assert_eq!(c.test_guard_places, ["/tmp/decoy", "/tmp/decoy-folder"]);
        let c = config(&["--enforce", "--default-roots", "--guard-signals", "told", "--test-guard-place", "/tmp/decoy"]);
        assert_eq!(c.test_guard_places.len(), 1, "a signal program alone has decoys too");
        let eight: Vec<String> = (0..8).map(|i| format!("/tmp/d{i}")).collect();
        let mut args: Vec<&str> = vec!["--enforce", "--default-roots", "--guard-files", "told"];
        for d in &eight {
            args.extend(["--test-guard-place", d]);
        }
        assert_eq!(config(&args).test_guard_places.len(), 8);
        args.extend(["--test-guard-place", "/tmp/ninth"]);
        assert!(parse_args(args.iter().map(OsString::from)).is_err(), "a ninth");
        let long = "x".repeat(1 << 20);
        let a: Vec<OsString> = ["--enforce", "--default-roots", "--guard-files", long.as_str()].iter().map(OsString::from).collect();
        let b: Vec<OsString> = ["--enforce", "--default-roots"].iter().map(OsString::from).chain((0..500_000).flat_map(|_| ["--guard-signals", "told"]).map(OsString::from)).collect();
        let started = std::time::Instant::now();
        let err = parse_args(a).expect_err("a megabyte is no word");
        assert!(err.len() < 200, "{}", err.len());
        assert!(parse_args(b).is_err(), "a repeat");
        assert!(started.elapsed() < std::time::Duration::from_millis(if cfg!(debug_assertions) { 2000 } else { 200 }), "{:?}", started.elapsed());
        for bad in [
            &["--guard-files"][..],
            &["--guard-signals"],
            &["--guard-files", "on"],
            &["--guard-signals", "yes"],
            &["--guard-files", ""],
            &["--guard-files", "Told"],
            &["--guard-files", "told", "--guard-files", "refused"],
            &["--guard-signals", "told", "--guard-signals", "told"],
            &["--outside", "off", "--guard-files", "refused"],
            &["--outside", "off", "--guard-signals", "told"],
            &["--guard-files", "told", "--outside", "off"],
            &["--test-guard-place", "/tmp/decoy"],
            &["--guard-files", "off", "--test-guard-place", "/tmp/decoy"],
            &["--guard-files", "told", "--test-guard-place", "relative"],
            &["--guard-files", "told", "--test-guard-place", "/tmp/a b/../c"],
            &["--guard-files", "told", "--test-guard-place"],
        ] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse_args(args.iter().map(OsString::from)).is_err(), "{bad:?}");
        }
        let c = config(&["--enforce", "--default-roots", "--outside", "off", "--guard-files", "off", "--guard-signals", "off"]);
        assert_eq!((c.outside, c.guard_files, c.guard_signals), (false, Setting::Off, Setting::Off), "off with the programs off is no conflict");
        assert!(USAGE.contains("[--guard-files off|told|refused]") && USAGE.contains("[--guard-signals off|told|refused]"));
        let help: String = USAGE.split_whitespace().collect::<Vec<_>>().join(" ");
        for said in [
            "--guard-files sets Guard's BPF programs for R-008 beyond the open",
            "not judged with off, which is the default",
            "a change of times alone is never refused",
            "--guard-signals sets the program for a session's signal, any but 0",
            "A process outside every session, the developer's among them, is never judged by either",
            "Both are off by default",
            "one made in between is judged from the next survey",
            "--test-guard-place PATH makes a file or folder Guard's own",
        ] {
            assert!(help.contains(said), "{said}");
        }
    }

    /// `--root-sockets` says which sessions are refused a connection to a
    /// socket as good as root: `told` by default, then `scripts`, then `all`,
    /// each word once; the two that load a program not with the BPF programs
    /// left out.
    #[test]
    fn the_sockets_as_good_as_root_are_refused_as_the_setting_says_and_told_by_default() {
        use super::RootSockets;
        let c = config(&["--enforce", "--default-roots"]);
        assert_eq!(c.root_sockets, RootSockets::Told, "absent means told");
        for (word, s) in [("told", RootSockets::Told), ("scripts", RootSockets::Scripts), ("all", RootSockets::All)] {
            let c = config(&["--enforce", "--default-roots", "--root-sockets", word]);
            assert_eq!(c.root_sockets, s, "{word}");
            assert_eq!(s.name(), word);
            assert_eq!(RootSockets::parse(word), Some(s));
        }
        assert_eq!(RootSockets::default(), RootSockets::Told);
        // Hostile input: a megabyte for the word, and a million words, each
        // answered with an error at once, the message short.
        let long = "x".repeat(1 << 20);
        let a: Vec<OsString> = ["--enforce", "--default-roots", "--root-sockets", long.as_str()].iter().map(OsString::from).collect();
        let b: Vec<OsString> = ["--enforce", "--default-roots"].iter().map(OsString::from).chain((0..500_000).flat_map(|_| ["--root-sockets", "all"]).map(OsString::from)).collect();
        let started = std::time::Instant::now();
        let err = parse_args(a).expect_err("a megabyte is no word");
        assert!(err.len() < 200, "{}", err.len());
        assert!(parse_args(b).is_err(), "a repeat");
        assert!(started.elapsed() < std::time::Duration::from_millis(if cfg!(debug_assertions) { 2000 } else { 200 }), "{:?}", started.elapsed());
        for bad in [
            &["--root-sockets"][..],
            &["--root-sockets", "refused"],
            &["--root-sockets", "on"],
            &["--root-sockets", ""],
            &["--root-sockets", "Scripts"],
            &["--root-sockets", "told", "--root-sockets", "told"],
            &["--root-sockets", "scripts", "--root-sockets", "all"],
            &["--outside", "off", "--root-sockets", "scripts"],
            &["--outside", "off", "--root-sockets", "all"],
            &["--root-sockets", "all", "--outside", "off"],
        ] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse_args(args.iter().map(OsString::from)).is_err(), "{bad:?}");
        }
        let c = config(&["--enforce", "--default-roots", "--outside", "off", "--root-sockets", "told"]);
        assert_eq!((c.outside, c.root_sockets), (false, RootSockets::Told), "told with the programs left out is no conflict");
        assert!(RootSockets::parse("all ").is_none() && RootSockets::parse("ALL").is_none());
        assert!(USAGE.contains("[--root-sockets told|scripts|all]"));
        let help: String = USAGE.split_whitespace().collect::<Vec<_>>().join(" ");
        for said in [
            "told, the default, refuses it to no session but an exposed or a content one",
            "scripts refuses it to an install or build script's session too",
            "all refuses it to every session",
            "None of them refuses the developer or anything outside every session",
        ] {
            assert!(help.contains(said), "{said}");
        }
    }

    /// R-038's setting: refused unless given, as `refused`, `told` or `off`,
    /// once, whatever else is given, and said in the help with what it
    /// leaves.
    #[test]
    fn the_path_lookalike_setting_is_refused_unless_given_and_each_choice_works() {
        use policy::footholds::Setting::{Off, Refused, Told};
        assert_eq!(config(&["--enforce", "--default-roots"]).path_lookalike, Refused);
        for (word, want) in [("refused", Refused), ("told", Told), ("off", Off)] {
            assert_eq!(config(&["--enforce", "--default-roots", "--path-lookalike", word]).path_lookalike, want, "{word}");
            let c = config(&["--enforce", "--default-roots", "--outside", "off", "--path-lookalike", word]);
            assert_eq!((c.path_lookalike, c.outside), (want, false), "{word}: it needs none of the BPF programs");
        }
        for bad in [&["--path-lookalike", "on"][..], &["--path-lookalike"], &["--path-lookalike", "Told"], &["--path-lookalike", "told", "--path-lookalike", "told"]] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse_args(args.iter().map(OsString::from)).is_err(), "{bad:?}");
        }
        assert!(USAGE.contains("[--path-lookalike off|told|refused]"));
        let help: String = USAGE.split_whitespace().collect::<Vec<_>>().join(" ");
        for said in [
            "--path-lookalike judges a session's putting a file, a folder or a link named guard, guard-launch, guard-setup or git-credential-guard in a folder on the PATH that R-013 names",
            "refused at the open, the empty file it made removed",
            "a rename or a link seen after it is made, which fanotify cannot refuse (a file renamed or linked into place is held, so that no process may open or run it, and a link is removed)",
            "A folder on the PATH that R-013 does not name is not judged",
        ] {
            assert!(help.contains(said), "{said}");
        }
    }

    /// The exposed switch: off unless given, as `off`, `told` or
    /// `refused`, once; the listing's
    /// interval a minute unless given, from a second to a day, and only
    /// with the switch on, where it has a use.
    #[test]
    fn the_exposed_switch_is_off_unless_given_and_its_listing_a_minute_apart() {
        use policy::footholds::Setting;
        let c = config(&["--enforce", "--default-roots"]);
        assert_eq!((c.exposed, c.listing_interval), (Setting::Off, DEFAULT_LISTING_INTERVAL));
        assert_eq!(DEFAULT_LISTING_INTERVAL, Duration::from_secs(60));
        for (word, s) in [("off", Setting::Off), ("told", Setting::Told), ("refused", Setting::Refused)] {
            assert_eq!(config(&["--enforce", "--default-roots", "--exposed-sessions", word]).exposed, s, "{word}");
        }
        let c = config(&["--enforce", "--default-roots", "--exposed-sessions", "told", "--listing-interval-s", "3600"]);
        assert_eq!((c.exposed, c.listing_interval), (Setting::Told, Duration::from_secs(3600)));
        assert_eq!(c.remote, Setting::Off, "each switch apart");
        for bad in [
            &["--exposed-sessions", "on"][..],
            &["--exposed-sessions"],
            &["--exposed-sessions", "told", "--exposed-sessions", "told"],
            &["--exposed-sessions", "told", "--listing-interval-s", "0"],
            &["--exposed-sessions", "told", "--listing-interval-s", "86401"],
            &["--exposed-sessions", "told", "--listing-interval-s", "x"],
            &["--exposed-sessions", "told", "--listing-interval-s", "60", "--listing-interval-s", "60"],
            &["--listing-interval-s", "60"],
            &["--exposed-sessions", "off", "--listing-interval-s", "60"],
        ] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        assert!(USAGE.contains("--exposed-sessions off|told|refused") && USAGE.contains("--listing-interval-s"));
    }

    /// The probing tripwire: told, past 5 different
    /// refusals within 10 minutes, unless given; each setting once, the
    /// threshold and window within their bounds, and neither with it off.
    #[test]
    fn the_tripwire_is_told_past_five_in_ten_minutes_unless_given() {
        use policy::tripwire::{Limits, Setting};
        assert_eq!(config(&["--enforce", "--default-roots"]).tripwire, Limits::default());
        for (word, s) in [("off", Setting::Off), ("told", Setting::Told), ("paused", Setting::Paused), ("stopped", Setting::Stopped)] {
            assert_eq!(config(&["--enforce", "--default-roots", "--tripwire", word]).tripwire.setting, s, "{word}");
        }
        let c = config(&["--enforce", "--default-roots", "--tripwire", "paused", "--tripwire-threshold", "3", "--tripwire-window-s", "60"]);
        assert_eq!(c.tripwire, Limits::new(Setting::Paused, 3, Duration::from_secs(60)).unwrap());
        let c = config(&["--enforce", "--default-roots", "--tripwire-threshold", "7"]);
        assert_eq!((c.tripwire.setting, c.tripwire.threshold), (Setting::Told, 7), "the threshold alone, told");
        // The day's threshold.
        assert_eq!(config(&["--enforce", "--default-roots"]).tripwire.day_threshold, 20);
        assert_eq!(config(&["--enforce", "--default-roots", "--tripwire-day-threshold", "30"]).tripwire.day_threshold, 30);
        for bad in [
            &["--tripwire", "refused"][..],
            &["--tripwire"],
            &["--tripwire", "told", "--tripwire", "told"],
            &["--tripwire-threshold", "0"],
            &["--tripwire-threshold", "65"],
            &["--tripwire-threshold", "x"],
            &["--tripwire-threshold", "3", "--tripwire-threshold", "3"],
            &["--tripwire-window-s", "0"],
            &["--tripwire-window-s", "86401"],
            &["--tripwire-window-s", "x"],
            &["--tripwire", "off", "--tripwire-threshold", "3"],
            &["--tripwire", "off", "--tripwire-window-s", "60"],
            &["--tripwire", "off", "--tripwire-day-threshold", "30"],
            &["--tripwire-day-threshold", "4"],
            &["--tripwire-day-threshold", "65"],
            &["--tripwire-day-threshold", "x"],
        ] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        assert!(USAGE.contains("--tripwire off|told|paused|stopped") && USAGE.contains("--tripwire-threshold") && USAGE.contains("--tripwire-window-s"));
        assert!(USAGE.contains("--tripwire-day-threshold N"));
    }

    #[test]
    fn a_run_needs_a_mode_and_a_root_and_takes_the_defaults() {
        let c = config(&["--enforce", "--default-roots"]);
        assert_eq!((c.mode, c.marks, c.deadline), (Mode::Enforce, Marks::Filesystem, DEFAULT_DEADLINE));
        assert_eq!(c.roots.len(), DEFAULT_ROOTS.len());
        // Claude Code from npm is a session too, by its package's entry script
        // where it has one.
        assert!(c.roots.iter().any(|r| r.kind == AgentKind::ClaudeCode && r.matcher == Matcher::Script("/node_modules/@anthropic-ai/claude-code/cli.js".into())));
        assert_eq!((c.stats_every, c.run, c.test_hold), (None, None, None));
        assert_eq!(c.control.as_deref(), Some("/run/guard-linux/control.sock"));
        assert!(parse(&["--default-roots"]).unwrap_err().contains("no default mode"));
        assert!(parse(&["--enforce"]).unwrap_err().contains("no --root"));
        assert!(parse(&["--enforce", "--observe", "--default-roots"]).is_err());
        assert_eq!(parse(&["--help"]), Ok(Command::Help));
    }

    /// Starts outside the session (`outside/`): refused by default, off
    /// only when asked; the session bus told by default, refused when set;
    /// the bus proxy off unless a path is given; a check's stand-in names.
    #[test]
    fn the_programs_for_starts_outside_the_session_are_on_by_default() {
        use crate::outside::record::Verdict;
        let c = config(&["--enforce", "--default-roots"]);
        assert_eq!((c.outside, c.session_bus, c.bus_proxy.clone(), c.test_refuse_sockets.clone()), (true, Verdict::Told, None, Vec::<String>::new()));
        let c = config(&[
            "--enforce",
            "--default-roots",
            "--outside",
            "off",
            "--session-bus",
            "refused",
            "--bus-proxy",
            "/run/guard-bus/%U/bus",
            "--test-refuse-socket",
            "/tmp/guard-outside-check/d.sock",
            "--test-refuse-socket",
            "/tmp/guard-outside-check/e.sock",
        ]);
        assert_eq!((c.outside, c.session_bus), (false, Verdict::Refused));
        // The program that tells how an open is made goes with the others,
        // unless it is named.
        for (given, want) in [(&[][..], true), (&["--outside", "on"], true), (&["--outside", "off"], false), (&["--open-flags", "off"], false), (&["--outside", "off", "--open-flags", "on"], true)] {
            let c = config(&[&["--enforce", "--default-roots"], given].concat());
            assert_eq!(c.open_flags, want, "{given:?}");
        }
        assert_eq!(c.bus_proxy.as_deref(), Some("/run/guard-bus/%U/bus"));
        assert_eq!(c.test_refuse_sockets.len(), 2);
        // The bus proxy is sessions' way to their bus, so naming it refuses
        // the real bus to them.
        let c = config(&["--enforce", "--default-roots", "--bus-proxy", "/run/guard-bus/%U/bus"]);
        assert_eq!(c.session_bus, Verdict::Refused);
        assert!(parse(&["--enforce", "--default-roots", "--bus-proxy", "/run/guard-bus/%U/bus", "--session-bus", "told"]).is_err(), "told and a proxy together");
        for bad in [
            &["--outside", "maybe"][..],
            &["--outside", "on", "--outside", "on"],
            &["--session-bus", "told", "--session-bus", "told"],
            &["--session-bus", "filtered"],
            &["--bus-proxy", "run/bus"],
            &["--bus-proxy", "/run/guard-bus/../bus"],
            &["--test-refuse-socket", "relative.sock"],
        ] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        let long = format!("/{}", "a".repeat(120));
        assert!(parse(&["--enforce", "--default-roots", "--bus-proxy", &long]).is_err(), "too long to be bound");
    }

    /// The report socket, which `guard` and its notifier read: offered only
    /// when asked for, at one absolute path.
    #[test]
    fn the_report_socket_is_offered_only_when_asked_for() {
        assert_eq!(config(&["--enforce", "--default-roots"]).report_socket, None);
        let c = config(&["--enforce", "--default-roots", "--report-socket", REPORT_SOCKET]);
        assert_eq!(c.report_socket.as_deref(), Some("/run/guard/guardd.sock"));
        #[cfg(target_os = "linux")]
        assert_eq!(REPORT_SOCKET, control::paths::SOCKET, "where guard asks on Linux");
        for bad in [&["--report-socket", "g.sock"][..], &["--report-socket", "/run/guard/"], &["--report-socket", "/a", "--report-socket", "/b"], &["--report-socket"]] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("--report-socket offers the socket guard and its notifier read"), "{usage}");
    }

    /// The decision log: a file only when one is named, at one absolute
    /// path, the one root's `guard log` reads on Linux; without it, records
    /// go to standard output, as the CI action reads them from the journal.
    #[test]
    fn the_decision_log_is_a_file_only_when_one_is_named() {
        assert_eq!(config(&["--enforce", "--default-roots"]).decision_log, None);
        let c = config(&["--enforce", "--default-roots", "--decision-log", control::paths::LINUX_DECISION_LOG]);
        assert_eq!(c.decision_log.as_deref(), Some("/var/lib/guard-linux/decisions.jsonl"));
        for bad in [&["--decision-log", "d.jsonl"][..], &["--decision-log", "/var/lib/guard-linux/"], &["--decision-log", "/a", "--decision-log", "/b"], &["--decision-log"]] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("--decision-log names the file each decision record is written to, root's alone"), "{usage}");
    }

    /// The log level is decisions unless given, each of the three is taken
    /// and no other word, once, and only with a decision log: at a level
    /// that records more, the records would otherwise reach the journal.
    #[test]
    fn the_log_level_is_decisions_unless_given_and_needs_a_decision_log() {
        let log = control::paths::LINUX_DECISION_LOG;
        assert_eq!(config(&["--enforce", "--default-roots"]).log_level, LogLevel::Decisions);
        assert_eq!(config(&["--enforce", "--default-roots", "--decision-log", log]).log_level, LogLevel::Decisions);
        for (word, level) in [("decisions", LogLevel::Decisions), ("sessions", LogLevel::Sessions), ("all", LogLevel::All)] {
            let c = config(&["--enforce", "--default-roots", "--decision-log", log, "--log-level", word]);
            assert_eq!((c.log_level, c.log_level.name()), (level, word));
        }
        assert_eq!(config(&["--enforce", "--default-roots", "--log-level", "decisions"]).log_level, LogLevel::Decisions, "the default level needs no log");
        for bad in [
            &["--log-level", "sessions"][..],
            &["--log-level", "all"],
            &["--decision-log", log, "--log-level", "Sessions"],
            &["--decision-log", log, "--log-level", "everything"],
            &["--decision-log", log, "--log-level", ""],
            &["--decision-log", log, "--log-level"],
            &["--decision-log", log, "--log-level", "all", "--log-level", "sessions"],
        ] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        assert!(LogLevel::Decisions < LogLevel::Sessions && LogLevel::Sessions < LogLevel::All);
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("--log-level, with --decision-log, says which events of a session are recorded"), "{usage}");
    }

    /// A request that a session be paused does nothing unless the settings name
    /// what it does and the detectors that may have a session paused:
    /// off by default, a detector only by a reason id Guard has and once,
    /// at least one where anything is done and none where nothing is.
    #[test]
    fn the_analysers_pause_is_off_unless_named_and_each_part_is_checked() {
        use control::hold::{Action, Setting};
        let log = control::paths::LINUX_DECISION_LOG;
        assert_eq!(config(&["--enforce", "--default-roots"]).analyser, Setting::default());
        assert_eq!(config(&["--enforce", "--default-roots", "--decision-log", log]).analyser.action, Action::Off);
        let c = config(&["--enforce", "--default-roots", "--analyser-action", "paused", "--analyser-hold", "staging", "--analyser-hold", "discovery_burst", "--analyser-per-day", "2"]);
        assert_eq!((c.analyser.action, c.analyser.detectors.clone(), c.analyser.per_day), (Action::Paused, vec!["staging".to_owned(), "discovery_burst".to_owned()], 2));
        assert_eq!(config(&["--enforce", "--default-roots", "--analyser-action", "told", "--analyser-hold", "staging"]).analyser.action, Action::Told);
        for bad in [
            &["--analyser-action", "paused"][..],
            &["--analyser-action", "told"],
            &["--analyser-hold", "staging"],
            &["--analyser-action", "off", "--analyser-hold", "staging"],
            &["--analyser-action", "Paused", "--analyser-hold", "staging"],
            &["--analyser-action", "stopped", "--analyser-hold", "staging"],
            &["--analyser-action", "paused", "--analyser-hold", "model_verdict"],
            &["--analyser-action", "paused", "--analyser-hold", "staging", "--analyser-hold", "staging"],
            &["--analyser-action", "paused", "--analyser-hold", "staging", "--analyser-per-day", "0"],
            &["--analyser-action", "paused", "--analyser-hold", "staging", "--analyser-per-day", "25"],
            &["--analyser-action", "paused", "--analyser-hold", "staging", "--analyser-per-day", "x"],
            &["--analyser-action", "paused", "--analyser-action", "told", "--analyser-hold", "staging"],
        ] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("--analyser-action says what a request of the analyser's that a session be paused does"), "{usage}");
    }

    #[test]
    fn the_starts_file_is_one_absolute_path() {
        config(&["--enforce", "--default-roots", crate::starts::FLAG, control::paths::LINUX_STARTS]);
        for bad in [&["starts"][..], &["/run/guard/"], &["/a", crate::starts::FLAG, "/b"], &[]] {
            let given: Vec<&str> = ["--enforce", "--default-roots", crate::starts::FLAG].iter().chain(bad).copied().collect();
            assert!(parse(&given).is_err(), "{bad:?}");
        }
    }

    /// The installer for a developer's machine names the decision log that
    /// root's `guard log` reads, and makes its folder root's alone.
    #[test]
    fn the_installer_names_the_decision_log_guard_reads() {
        let setup = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/linux/guard-setup.sh")).unwrap();
        let (dir, file) = control::paths::LINUX_DECISION_LOG.rsplit_once('/').unwrap();
        assert!(setup.contains(&format!("\nDECISION_DIR={dir}\n")), "the folder");
        assert!(setup.contains(&format!("\nDECISION_LOG=$DECISION_DIR/{file}\n")), "the file");
        assert!(setup.contains(" --decision-log $DECISION_LOG "), "guardd-linux is given it");
        assert!(setup.contains("install -d -m 0700 -o root -g root \"$DECISION_DIR\""), "its folder is root's alone");
    }

    /// The installer gives guardd-linux the bus proxy's answer socket at
    /// the path the proxy asks by default, and its mapping file, and listens
    /// for the proxy in each account's runtime folder at the name both
    /// programs share, its socket the account's alone and gone once stopped
    /// (`systemd.socket(5)`, `SocketMode=` and `RemoveOnStop=`).
    #[test]
    fn the_installer_gives_the_bus_proxy_its_paths() {
        let setup = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/linux/guard-setup.sh")).unwrap();
        assert!(setup.contains(&format!("\nBUS_SOCKET={}\n", crate::bus_wire::DEFAULT_BUS_SOCKET)), "the answer socket");
        assert!(setup.contains("\nSECRET_ITEMS=$ETC/secret-items\n"), "the mapping");
        assert!(setup.contains(" --bus-socket $BUS_SOCKET --secret-items-file $SECRET_ITEMS"), "guardd-linux is given both");
        assert!(setup.contains(&format!("ListenStream=%t/{}\n", crate::bus_wire::PROXY_NAME)), "the proxy's socket, where the BPF programs send a session");
        assert!(setup.contains("SocketMode=0600\n") && setup.contains("RemoveOnStop=yes\n") && setup.contains("WantedBy=sockets.target\n"));
        assert!(setup.contains("ExecStart=$BUS_PROXY\n"), "the proxy itself");
    }

    /// With the proxy installed, the installer has guardd-linux send each
    /// account's sessions to the proxy's socket in that account's runtime
    /// folder, the path the proxy listens at, and so refuse them the real
    /// bus. Its unit writes `%%U`, which systemd hands on as `%U`, since
    /// systemd reads `%U` in a unit as its own manager's uid, 0 in root's,
    /// which would send every account's sessions to root's folder
    /// (`systemd.unit(5)`, "Specifiers").
    #[test]
    fn the_installer_sends_each_accounts_sessions_to_its_bus_proxy() {
        use crate::outside::record::Verdict;
        let setup = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/linux/guard-setup.sh")).unwrap();
        let at = setup.lines().find_map(|l| l.strip_prefix("BUS_PROXY_AT=")).expect("the proxy's path for guardd-linux");
        assert!(setup.contains("printf ' --bus-proxy %s' \"$BUS_PROXY_AT\""), "given to guardd-linux");
        // As systemd hands it on: each %% one %.
        let template = at.replace("%%", "%");
        assert!(at.contains("%%U") && !template.contains("%%"), "{at}");
        let c = config(&["--enforce", "--default-roots", "--bus-proxy", &template]);
        assert_eq!((c.bus_proxy.as_deref(), c.session_bus), (Some(template.as_str()), Verdict::Refused));
        for uid in [0, 1000, u32::MAX] {
            assert_eq!(crate::outside::tables::proxy_path(&template, uid), crate::bus_wire::proxy_socket(uid), "uid {uid}");
        }
    }

    /// The notifier's user unit is started again however it ends, a signal
    /// included, which `Restart=on-failure` takes for a clean exit
    /// (`systemd.service(5)`).
    #[test]
    fn the_notifier_is_started_again_however_it_ends() {
        let setup = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../packaging/linux/guard-setup.sh")).unwrap();
        assert!(setup.contains("ExecStart=$BIN/guard notify\nRestart=always\n"), "the notifier's unit");
    }

    /// Each root rule as `guard status` is given it: as the configuration
    /// names it, as `guardd` gives its roots, so `guard` words both alike.
    #[test]
    fn each_root_is_given_as_the_configuration_names_it() {
        let given: Vec<String> = DEFAULT_ROOTS.iter().map(|r| root_spec(&parse_root(r).unwrap())).collect();
        assert_eq!(given, DEFAULT_ROOTS);
        for spec in ["copilot_cli:file:copilot", "aider:script:/bin/aider-chat/aider.py", "install_script:path:/opt/x"] {
            assert_eq!(root_spec(&parse_root(spec).unwrap()), spec);
        }
        // One of Apple's own programs, which no rule on Linux names, in the
        // form guardd gives it on macOS.
        let platform = RootRule { kind: model::AgentKind::ClaudeCode, matcher: Matcher::Platform("com.apple.Preview".into()) };
        assert_eq!(root_spec(&platform), "claude_code:platform:com.apple.Preview");
    }

    /// The control socket: its own path, or none, but not both, and never
    /// a path that is not absolute or that names a folder.
    #[test]
    fn the_account_socket_is_offered_only_when_asked_for() {
        assert_eq!(config(&["--enforce", "--default-roots"]).account_socket, None);
        let c = config(&["--enforce", "--default-roots", "--account-socket", crate::wire::DEFAULT_ACCOUNT_SOCKET]);
        assert_eq!(c.account_socket.as_deref(), Some("/run/guard-linux-account/account.sock"));
        for bad in [&["--account-socket", "a.sock"][..], &["--account-socket", "/run/a/"], &["--account-socket", "/a", "--account-socket", "/b"], &["--account-socket"]] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        assert!(USAGE.replace("\n  ", " ").contains("--account-socket offers a second socket"));
    }

    /// The account socket answers only the
    /// accounts the service names, each once, never root, and only with the
    /// socket offered.
    #[test]
    fn the_account_socket_answers_only_the_accounts_named() {
        let socket = crate::wire::DEFAULT_ACCOUNT_SOCKET;
        let named = parse(&["--enforce", "--default-roots", "--account-socket", socket, "--account-allow", "runner", "--account-allow", "1001", "--account-allow", "runner"]);
        assert!(named.is_ok(), "{named:?}");
        let Ok(Command::Run(c)) = named else { unreachable!() };
        assert_eq!(c.account_allow, ["runner", "1001"]);
        assert!(config(&["--enforce", "--default-roots", "--account-socket", socket]).account_allow.is_empty());
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("--account-allow names an account"), "{usage}");
        assert!(usage.contains("With none named, the account socket answers no account"), "{usage}");
        for bad in [&["--account-allow", "root"][..], &["--account-allow", "0"], &["--account-allow", ""], &["--account-allow", "a b"], &["--account-allow"]] {
            let mut args = vec!["--enforce", "--default-roots", "--account-socket", socket];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        assert!(parse(&["--enforce", "--default-roots", "--account-allow", "runner"]).unwrap_err().contains("--account-socket"));
    }

    #[test]
    fn the_control_socket_is_named_or_offered_not_at_all() {
        assert_eq!(config(&["--enforce", "--default-roots", "--control", "/run/t/c.sock"]).control.as_deref(), Some("/run/t/c.sock"));
        assert_eq!(config(&["--enforce", "--default-roots", "--no-control"]).control, None);
        for bad in [&["--control", "c.sock"][..], &["--control", "/run/t/"], &["--control", "/a", "--no-control"], &["--no-control", "--no-control"], &["--control"]] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn every_option_parses_and_bad_values_are_refused() {
        let c = config(&[
            "--observe",
            "--marks",
            "inodes",
            "--root",
            "claude_code:path:/opt/stand-in/agent-sh",
            "--home",
            "/home/dev",
            "--deadline-ms",
            "250",
            "--stats-every",
            "10",
            "--run",
            "r1",
            "--test-hold",
            "/home/dev/.hold/:2000000",
        ]);
        assert_eq!((c.mode, c.marks), (Mode::Observe, Marks::Inodes));
        assert_eq!(c.roots, vec![RootRule { kind: AgentKind::ClaudeCode, matcher: Matcher::Path("/opt/stand-in/agent-sh".into()) }]);
        assert_eq!(c.homes, vec!["/home/dev".to_owned()]);
        assert_eq!(c.deadline, Duration::from_millis(250));
        assert_eq!(c.stats_every, Some(Duration::from_secs(10)));
        assert_eq!(c.test_hold, Some(("/home/dev/.hold/".to_owned(), Duration::from_secs(2))));
        let base = ["--enforce", "--default-roots"];
        for bad in [
            &["--marks", "mount"][..],
            &["--home", "home/dev"],
            &["--deadline-ms", "5"],
            &["--deadline-ms", "fast"],
            &["--stats-every", "0"],
            &["--run", " "],
            &["--test-hold", "/x:0"],
            &["--test-hold", "x:5"],
            &["--marks", "inodes", "--marks", "inodes"],
            &["--verbose"],
            &["--test-tracing", "--test-tracing"],
        ] {
            let args: Vec<&str> = base.iter().chain(bad.iter()).copied().collect();
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        // Test only: the programs on security functions kept as tracing
        // programs where the kernel runs the bpf LSM, for a check to read the
        // runs the kernel skips; off unless given.
        assert!(!c.test_tracing);
        assert!(config(&["--enforce", "--default-roots", "--test-tracing"]).test_tracing);
        // A small connector buffer and pending map, for a check to make a loss
        // and an overflow; within bounds, once.
        assert_eq!((c.test_connector_buffer, c.test_pending_max), (None, None));
        let t = config(&["--enforce", "--default-roots", "--test-connector-buffer", "4096", "--test-pending-max", "64"]);
        assert_eq!((t.test_connector_buffer, t.test_pending_max), (Some(4096), Some(64)));
        // Each said loudly at the start, for checks alone; none said where none
        // is given.
        assert!(test_flags_said(&c).is_empty());
        let said = test_flags_said(&t);
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].starts_with("TEST ONLY: --test-connector-buffer 4096") && said[1].starts_with("TEST ONLY: --test-pending-max 64"), "{said:?}");
        assert!(said.iter().all(|s| s.contains("for checks alone")), "{said:?}");
        for bad in [
            &["--test-connector-buffer", "100"][..],
            &["--test-connector-buffer", "9000000"],
            &["--test-connector-buffer", "4096", "--test-connector-buffer", "4096"],
            &["--test-pending-max", "8"],
            &["--test-pending-max", "70000"],
            &["--test-pending-max", "many"],
        ] {
            let args: Vec<&str> = base.iter().chain(bad.iter()).copied().collect();
            assert!(parse(&args).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn closed_paths_are_absolute_and_plain_and_each_kept_once() {
        let c = config(&[
            "--enforce",
            "--default-roots",
            "--closed",
            "/home/runner/work/_temp/",
            "--closed",
            "/home/runner/work/_temp/_runner_file_commands",
            "--closed",
            "/home/runner/work/_temp",
        ]);
        assert_eq!(c.closed, ["/home/runner/work/_temp", "/home/runner/work/_temp/_runner_file_commands"]);
        assert!(config(&["--enforce", "--default-roots"]).closed.is_empty());
        for bad in ["/", "//", "relative/_temp", "/a//b", "/a/./b", "/a/../b", "", "--default-roots"] {
            assert!(parse(&["--enforce", "--default-roots", "--closed", bad]).is_err(), "{bad:?}");
        }
        assert!(parse(&["--enforce", "--default-roots", "--closed"]).is_err());
    }

    /// The help says what each kind of marks sees of a closed folder, and
    /// how long a late open there waits for its decision.
    #[test]
    fn the_help_states_the_closed_paths_limits() {
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("With --marks inodes only the files directly in each closed folder are seen"), "{usage}");
        assert!(usage.contains("a rename, a removal or a link, which opens nothing, is not seen"), "{usage}");
        assert!(usage.contains(&format!("waited up to {} s for the decision", crate::watchdog::HOLD.as_secs())), "{usage}");
        assert!(!usage.contains("open anything under"), "{usage}");
    }

    /// A closed path not there at the start is warned of, in the words of
    /// the marks in use.
    #[test]
    fn a_closed_path_not_there_is_warned_of() {
        let closed = ["/home/runner/work/_temp".to_owned(), "/not/made/yet".to_owned()];
        let exists = |p: &str| p == "/home/runner/work/_temp";
        let fs = missing_closed(&closed, Marks::Filesystem, exists);
        assert_eq!(fs, ["the closed path /not/made/yet is not there; made later, it is closed only if its file system is marked"]);
        let inodes = missing_closed(&closed, Marks::Inodes, exists);
        assert_eq!(inodes, ["the closed path /not/made/yet is not there, so nothing in it is seen until guardd-linux starts again"]);
        assert!(missing_closed(&closed, Marks::Inodes, |_| true).is_empty());
    }

    #[test]
    fn a_closed_path_is_kept_with_its_real_path_beside_it() {
        let closed = ["/var/run/runner".to_owned(), "/home/runner/work/_temp".to_owned(), "/not/made/yet".to_owned()];
        let real = |p: &str| match p {
            "/var/run/runner" => Some("/run/runner".to_owned()),
            "/home/runner/work/_temp" => Some(p.to_owned()),
            _ => None,
        };
        assert_eq!(with_real_paths(&closed, real), ["/var/run/runner", "/run/runner", "/home/runner/work/_temp", "/not/made/yet"]);
        // A real path that is not plain, which no kernel gives, is not added.
        assert_eq!(with_real_paths(&closed[..1], |_| Some("relative".to_owned())), ["/var/run/runner"]);
    }

    #[test]
    fn roots_take_the_linux_forms_only() {
        for (spec, kind, matcher) in [
            ("claude_code:path:/home/*/.local/share/claude/versions/*", AgentKind::ClaudeCode, Matcher::Path("/home/*/.local/share/claude/versions/*".into())),
            ("codex:file:codex", AgentKind::Codex, Matcher::FileName("codex".into())),
            ("codex:file:codex-*", AgentKind::Codex, Matcher::FileName("codex-*".into())),
            ("claude_code:path:/**/claude/versions/*", AgentKind::ClaudeCode, Matcher::Path("/**/claude/versions/*".into())),
            ("gemini_cli:script:/bundle/gemini.js", AgentKind::GeminiCli, Matcher::Script("/bundle/gemini.js".into())),
            ("install_script:npm", AgentKind::InstallScript, Matcher::NpmInstallScript),
            ("build_script:cargo", AgentKind::BuildScript, Matcher::CargoBuildScript),
            ("build_script:python", AgentKind::BuildScript, Matcher::PythonBuild),
            ("build_script:ruby", AgentKind::BuildScript, Matcher::RubyBuild),
        ] {
            assert_eq!(parse_root(spec), Ok(RootRule { kind, matcher }), "{spec}");
        }
        for bad in [
            "claude_code:team:Q6L2SF6YDW:com.anthropic.claude-code",
            "codex:signing:codex",
            "claude_code:path:relative",
            "codex:file:bin/codex",
            "install_script:script:/a/b",
            "gemini_cli:script:/gemini.js",
            "self_test:path:/x",
            "claude_code:path:",
            "claude_code",
        ] {
            assert!(parse_root(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn homes_come_from_passwd_under_home_and_root() {
        let passwd = "root:x:0:0:root:/root:/bin/bash\n\
                      daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
                      admin:x:1000:109::/home/admin:/bin/bash\n\
                      dev:x:1001:1001::/home/dev:/bin/sh\n\
                      odd:x:1002:1002::/home/odd/deeper:/bin/sh\n\
                      bare:x:1003:1003::/home/:/bin/sh\n\
                      dup:x:1004:1004::/home/dev:/bin/sh\n";
        assert_eq!(homes_in_passwd(passwd), vec!["/home/admin", "/home/dev", "/root"]);
    }

    /// The consumers file: named once, by a plain absolute path.
    #[test]
    fn the_consumers_file_is_named_once_by_a_plain_absolute_path() {
        assert_eq!(config(&["--enforce", "--default-roots"]).consumers_file, None);
        let c = config(&["--enforce", "--default-roots", "--consumers-file", "/etc/guard-linux/consumers"]);
        assert_eq!(c.consumers_file.as_deref(), Some("/etc/guard-linux/consumers"));
        assert!(c.consumers.is_empty());
        for bad in [
            &["--consumers-file", "consumers"][..],
            &["--consumers-file", "/etc/guard-linux/"],
            &["--consumers-file", "/etc/../consumers"],
            &["--consumers-file", "/"],
            &["--consumers-file", "/a", "--consumers-file", "/b"],
            &["--consumers-file"],
        ] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("--consumers-file names a file of root's alone"), "{usage}");
    }

    #[test]
    fn the_canaries_register_is_named_once_by_a_plain_absolute_path_and_off_unless_given() {
        assert_eq!(config(&["--enforce", "--default-roots"]).canaries_register, None);
        let c = config(&["--enforce", "--default-roots", "--canaries-register", "/etc/guard-linux/canaries"]);
        assert_eq!(c.canaries_register.as_deref(), Some("/etc/guard-linux/canaries"));
        for bad in [
            &["--canaries-register", "canaries"][..],
            &["--canaries-register", "/etc/guard-linux/"],
            &["--canaries-register", "/etc/../canaries"],
            &["--canaries-register", "/"],
            &["--canaries-register", "/a", "--canaries-register", "/b"],
            &["--canaries-register"],
        ] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("--canaries-register names the decoy credentials' register"), "{usage}");
    }

    /// The record of held files: `/var/lib/guard-linux/held` unless named
    /// once, by a plain absolute path; and the help says it is read before
    /// any open is answered and fails closed.
    #[test]
    fn the_held_file_is_var_lib_unless_named_once_by_a_plain_absolute_path() {
        assert_eq!(config(&["--enforce", "--default-roots"]).held_file, "/var/lib/guard-linux/held");
        let c = config(&["--enforce", "--default-roots", "--held-file", "/var/lib/guard-test/held"]);
        assert_eq!(c.held_file, "/var/lib/guard-test/held");
        for bad in [
            &["--held-file", "held"][..],
            &["--held-file", "/var/lib/guard-linux/"],
            &["--held-file", "/var/../held"],
            &["--held-file", "/a", "--held-file", "/b"],
            &["--held-file"],
        ] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("--held-file names the record of the files held"), "{usage}");
        assert!(usage.contains("every file in a place that runs code later is held"), "{usage}");
    }

    /// Guard's own git helper: named once, by a plain absolute path; none
    /// unless given.
    #[test]
    fn the_git_helper_is_named_once_by_a_plain_absolute_path() {
        assert_eq!(config(&["--enforce", "--default-roots"]).git_helper, None);
        let helper = "/usr/local/libexec/guard-linux/git-credential-guard";
        let c = config(&["--enforce", "--default-roots", "--git-helper", helper]);
        assert_eq!(c.git_helper.as_deref(), Some(helper));
        for bad in [
            &["--git-helper", "git-credential-guard"][..],
            &["--git-helper", "/usr/local/libexec/"],
            &["--git-helper", "/usr/../git-credential-guard"],
            &["--git-helper", "/a", "--git-helper", "/b"],
            &["--git-helper"],
        ] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            assert!(parse(&args).is_err(), "{bad:?}");
        }
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("--git-helper names Guard's own git helper"), "{usage}");
    }

    /// Sessions' programs without core dumps: off unless given, and the
    /// help says why it lets a dumpable consumer bind.
    #[test]
    fn sessions_are_given_no_core_dumps_only_when_asked() {
        assert!(!config(&["--enforce", "--default-roots"]).stand_in);
        assert!(config(&["--enforce", "--default-roots", "--stand-in"]).stand_in);
        assert!(parse(&["--enforce", "--default-roots", "--stand-in", "--stand-in"]).is_err());
        assert!(!config(&["--enforce", "--default-roots", "--stand-in"]).stand_in_for_stall);
        let stalled = config(&["--enforce", "--default-roots", crate::cover::FLAG]);
        assert!(stalled.stand_in && stalled.stand_in_for_stall);
        assert!(parse(&["--enforce", "--default-roots", crate::cover::FLAG, crate::cover::FLAG]).is_err());
        assert!(!config(&["--enforce", "--default-roots"]).no_session_cores);
        assert!(config(&["--enforce", "--default-roots", "--no-session-cores"]).no_session_cores);
        assert!(parse(&["--enforce", "--default-roots", "--no-session-cores", "--no-session-cores"]).is_err());
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("--no-session-cores gives every program a session starts a limit of 0 on core files"), "{usage}");
        assert!(usage.contains("Off unless given"), "{usage}");
        // The account may lower its own hard limit, so a tool whose start was
        // missed is not kept from binding by its limit, but by the daemon
        // binding only a program it saw start.
        assert!(usage.contains("a tool binds whenever its hard limit is 0, whoever set it"), "{usage}");
        assert!(!usage.contains("keeps its limit, so its consumers bind nothing"), "{usage}");
    }

    /// The help says the file is read again on SIGHUP, and that opens
    /// wait meanwhile, answered from the fail-closed path past the deadline.
    #[test]
    fn the_help_says_the_consumers_file_is_read_again_on_sighup() {
        let usage = USAGE.replace("\n  ", " ");
        assert!(usage.contains("again when guardd-linux is sent SIGHUP"), "{usage}");
        assert!(usage.contains("answered from the fail-closed path"), "{usage}");
    }

    #[test]
    fn consumers_are_bound_by_their_file_alone() {
        let sha = "ab".repeat(32);
        let ssh = format!("ssh:file:/usr/bin/ssh:sha256:{sha}");
        let git = format!("git:file:/usr/lib/git-core/git:sha256:{sha}");
        let c = config(&["--enforce", "--default-roots", "--consumer", &ssh, "--consumer", &git]);
        assert_eq!(c.consumers, vec![Consumer::parse(&ssh).unwrap(), Consumer::parse(&git).unwrap()]);
        assert!(config(&["--enforce", "--default-roots"]).consumers.is_empty());
        let cdhash = format!("gh:cdhash:{}", "ab".repeat(20));
        let relative = format!("ssh:file:usr/bin/ssh:sha256:{sha}");
        for bad in ["ssh:platform:com.apple.ssh", &cdhash, &relative, "--default-roots"] {
            assert!(parse(&["--enforce", "--default-roots", "--consumer", bad]).is_err(), "{bad}");
        }
    }

    /// `--module-loads` is off, told or refused, off by default, given once,
    /// and not with `--outside off`; the usage and the help name it.
    #[test]
    fn module_loads_is_off_told_or_refused_and_off_by_default() {
        use policy::footholds::Setting::{Off, Refused, Told};
        assert_eq!(config(&["--enforce", "--default-roots"]).module_loads, Off, "absent means off");
        for (word, s) in [("off", Off), ("told", Told), ("refused", Refused)] {
            let c = config(&["--enforce", "--default-roots", "--module-loads", word]);
            assert_eq!((c.module_loads, c.exec_by_fd, c.attach), (s, Off, Off), "{word}: its own setting alone");
        }
        for bad in [&["--module-loads"][..], &["--module-loads", "on"], &["--module-loads", "told", "--module-loads", "told"], &["--outside", "off", "--module-loads", "refused"]] {
            let args: Vec<OsString> = ["--enforce", "--default-roots"].iter().chain(bad).map(OsString::from).collect();
            assert!(parse_args(args).is_err(), "{bad:?}");
        }
        assert_eq!(config(&["--enforce", "--default-roots", "--outside", "off", "--module-loads", "off"]).module_loads, Off);
        let help: String = USAGE.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(help.contains("[--module-loads off|told|refused]") && help.contains("--module-loads sets Guard's BPF program for R-047"));
        assert!(help.contains("In a remote login refused also stops ordinary work, such as ss, which then shows less than there is"), "the everyday work it stops");
    }

    /// `--exec-by-fd` is off, told or refused, off by default, given once, and
    /// not with `--outside off`, which loads no program; the usage and the help
    /// name it.
    #[test]
    fn exec_by_fd_is_off_told_or_refused_and_off_by_default() {
        use policy::footholds::Setting::{Off, Refused, Told};
        assert_eq!(config(&["--enforce", "--default-roots"]).exec_by_fd, Off, "absent means off");
        for (word, s) in [("off", Off), ("told", Told), ("refused", Refused)] {
            let c = config(&["--enforce", "--default-roots", "--exec-by-fd", word]);
            assert_eq!((c.exec_by_fd, c.guard_files, c.attach), (s, Off, Off), "{word}: its own setting alone");
        }
        let long = "x".repeat(4096);
        for bad in [
            &["--exec-by-fd"][..],
            &["--exec-by-fd", "on"],
            &["--exec-by-fd", ""],
            &["--exec-by-fd", "Told"],
            &["--exec-by-fd", "told", "--exec-by-fd", "refused"],
            &["--outside", "off", "--exec-by-fd", "refused"],
            &["--exec-by-fd", "told", "--outside", "off"],
            &["--exec-by-fd", long.as_str()],
        ] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            let a: Vec<OsString> = args.iter().map(OsString::from).collect();
            let err = parse_args(a).expect_err("refused");
            assert!(err.len() < 200, "a bounded message: {err}");
        }
        let c = config(&["--enforce", "--default-roots", "--outside", "off", "--exec-by-fd", "off"]);
        assert_eq!((c.outside, c.exec_by_fd), (false, Off), "off with the program off is no conflict");
        assert!(USAGE.contains("[--exec-by-fd off|told|refused]"));
        let help: String = USAGE.split_whitespace().collect::<Vec<_>>().join(" ");
        for said in [
            "--exec-by-fd sets Guard's BPF program for R-046, a session's run of a program from an open file",
            "off, which is the default, judges none",
            "container runtimes, which run outside every session, run programs from descriptors as ordinary work",
            "Not with --outside off, which loads no program.",
        ] {
            assert!(help.contains(said), "{said}");
        }
    }

    /// `--hidden-attributes` is off or told and never refused, off by default,
    /// given once, and not with `--outside off`; the usage and the help name
    /// it, and it is no other program's setting.
    #[test]
    fn hidden_attributes_is_off_or_told_never_refused_and_off_by_default() {
        use policy::footholds::Setting::{Off, Told};
        assert_eq!(config(&["--enforce", "--default-roots"]).hidden_attributes, Off, "absent means off");
        for (word, s) in [("off", Off), ("told", Told)] {
            let c = config(&["--enforce", "--default-roots", "--hidden-attributes", word]);
            assert_eq!((c.hidden_attributes, c.exec_by_fd, c.guard_files), (s, Off, Off), "{word}: its own setting alone");
        }
        let long = "x".repeat(4096);
        for bad in [
            &["--hidden-attributes"][..],
            &["--hidden-attributes", "refused"],
            &["--hidden-attributes", "on"],
            &["--hidden-attributes", ""],
            &["--hidden-attributes", "Told"],
            &["--hidden-attributes", "told", "--hidden-attributes", "off"],
            &["--outside", "off", "--hidden-attributes", "told"],
            &["--hidden-attributes", "told", "--outside", "off"],
            &["--hidden-attributes", long.as_str()],
        ] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            let a: Vec<OsString> = args.iter().map(OsString::from).collect();
            let err = parse_args(a).expect_err("refused");
            assert!(err.len() < 200, "a bounded message: {err}");
        }
        let refused = parse_args(["--enforce", "--default-roots", "--hidden-attributes", "refused"].map(OsString::from)).expect_err("never refused");
        assert!(refused.contains("never refused") && refused.contains("setcap"), "{refused}");
        let c = config(&["--enforce", "--default-roots", "--outside", "off", "--hidden-attributes", "off", "--exec-by-fd", "off"]);
        assert_eq!((c.outside, c.hidden_attributes), (false, Off), "off with the programs off is no conflict");
        assert!(USAGE.contains("[--hidden-attributes off|told]"));
        let help: String = USAGE.split_whitespace().collect::<Vec<_>>().join(" ");
        for said in [
            "--hidden-attributes sets Guard's BPF program for R-046's other act",
            "whose value is 256 bytes or more",
            "a proposal and no measurement",
            "Refused is not offered, since the hook also carries setcap and every package install's attributes",
            "security., system. and trusted. attributes are never judged",
        ] {
            assert!(help.contains(said), "{said}");
        }
    }

    /// `--trace-programs` is off, told or refused, off by default, given once,
    /// and not with `--outside off`; `--test-trace-place` names at most eight
    /// plain absolute paths and only with it on; the usage and the help name
    /// both.
    #[test]
    fn trace_programs_is_off_told_or_refused_and_off_by_default_and_its_decoys_need_it() {
        use policy::footholds::Setting::{Off, Refused, Told};
        let c = config(&["--enforce", "--default-roots"]);
        assert_eq!((c.trace_programs, c.test_trace_places.len(), c.guard_files, c.exec_by_fd), (Off, 0, Off, Off), "absent means off");
        for (word, s) in [("off", Off), ("told", Told), ("refused", Refused)] {
            let c = config(&["--enforce", "--default-roots", "--trace-programs", word]);
            assert_eq!((c.trace_programs, c.guard_files, c.guard_signals), (s, Off, Off), "{word}: its own setting alone");
        }
        let c = config(&["--enforce", "--default-roots", "--trace-programs", "refused", "--test-trace-place", "/tmp/decoy", "--test-trace-place", "/tmp/decoy2"]);
        assert_eq!(c.test_trace_places, ["/tmp/decoy", "/tmp/decoy2"]);
        let mut args: Vec<&str> = vec!["--enforce", "--default-roots", "--trace-programs", "told"];
        let places: Vec<String> = (0..8).map(|i| format!("/tmp/d{i}")).collect();
        for p in &places {
            args.extend(["--test-trace-place", p]);
        }
        assert_eq!(config(&args).test_trace_places.len(), 8, "eight");
        args.extend(["--test-trace-place", "/tmp/ninth"]);
        assert!(parse_args(args.iter().map(OsString::from)).is_err(), "a ninth is refused");
        let long = "x".repeat(4096);
        for bad in [
            &["--trace-programs"][..],
            &["--trace-programs", "on"],
            &["--trace-programs", ""],
            &["--trace-programs", "Told"],
            &["--trace-programs", "told", "--trace-programs", "refused"],
            &["--outside", "off", "--trace-programs", "refused"],
            &["--trace-programs", "told", "--outside", "off"],
            &["--trace-programs", long.as_str()],
            &["--test-trace-place", "/tmp/decoy"],
            &["--trace-programs", "off", "--test-trace-place", "/tmp/decoy"],
            &["--trace-programs", "told", "--test-trace-place", "relative"],
            &["--trace-programs", "told", "--test-trace-place", "/tmp/a b/../c"],
            &["--trace-programs", "told", "--test-trace-place"],
        ] {
            let mut args = vec!["--enforce", "--default-roots"];
            args.extend_from_slice(bad);
            let a: Vec<OsString> = args.iter().map(OsString::from).collect();
            let err = parse_args(a).expect_err("refused");
            assert!(err.len() < 200, "a bounded message: {err}");
        }
        let c = config(&["--enforce", "--default-roots", "--outside", "off", "--trace-programs", "off"]);
        assert_eq!((c.outside, c.trace_programs), (false, Off), "off with the programs off is no conflict");
        assert!(USAGE.contains("[--trace-programs off|told|refused]"));
        let help: String = USAGE.split_whitespace().collect::<Vec<_>>().join(" ");
        for said in [
            "--trace-programs sets what Guard's BPF programs for R-008 do with a session's change to a record of what happened",
            "a plain touch, which names no time, is let through",
            "a rename or a removal of a record is not judged by these programs",
            "--test-trace-place PATH makes a file a record for these programs",
        ] {
            assert!(help.contains(said), "{said}");
        }
    }
}
